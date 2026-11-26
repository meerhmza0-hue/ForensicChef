import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { LogRecord } from '../src/core/types';
import { unwrap } from '../src/core/decompress';
import { pickParser } from '../src/parsers';
import { readHeader } from '../src/parsers/journal';
import { bruteForce } from '../src/views/analysis';

/*
 * Fixtures were written by systemd itself (systemd-journal-remote 249 on Ubuntu 22.04 and
 * 256 on Kali) from one synthetic export stream, and each passes `journalctl --verify`.
 * journal.json / journal.export are `journalctl -o json|export` of the same entries.
 */
const BINARY = ['compact-zstd', 'compact-lz4', 'compact-xz', 'compact-none', 'regular-lz4', 'v249-zstd'].map((n) => `${n}.journal.gz`);
const ALL = [...BINARY, 'journal.json', 'journal.export'];

async function bytes(name: string) {
  return (await unwrap(new Uint8Array(readFileSync(new URL(`./fixtures/journal/${name}`, import.meta.url))))).data;
}
function run(data: Uint8Array, name = 'system.journal') {
  const p = pickParser(data.subarray(0, 65536), name);
  const out: LogRecord[] = [];
  p.parse(data, { fileName: name, lastModified: 0, fileId: 0 }, (b) => out.push(...b));
  return { parser: p.id, records: out };
}
const parse = async (name: string) => run(await bytes(name), name);
const view = (r: LogRecord) => ({ ts: r.ts, host: r.host, app: r.app, pid: r.pid, level: r.level, message: r.message, event: r.fields.event });

describe('systemd journal', () => {
  it('reads the header: compact vs regular layout', async () => {
    for (const n of BINARY) expect([n, readHeader(await bytes(n)).compact]).toEqual([n, n.startsWith('compact')]);
  });

  it('produces identical records from every layout, compression and text export', async () => {
    const base = (await parse('journal.json')).records.map(view);
    expect(base).toHaveLength(13);
    for (const n of ALL) {
      const { parser, records } = await parse(n);
      expect([n, parser]).toEqual([n, 'journal']);
      expect(records.filter((r) => r.fields.unparsed)).toEqual([]);
      expect([n, records.map(view)]).toEqual([n, base]);
    }
  });

  it('maps journal fields onto records', async () => {
    const r = (await parse('compact-xz.journal.gz')).records;
    expect(r[0]).toMatchObject({ app: 'kernel', level: 'notice', host: 'web1', ts: Date.parse('2024-03-01T10:00:00Z'),
      fields: { transport: 'kernel', facility: 'kern', boot_id: '5d6c0f2e8a4b4c1e9f7a3b2c1d0e9f8a', seqnum: 1 } });
    expect(r[2]).toMatchObject({ app: 'sshd', pid: 1200, fields: { unit: 'ssh.service', exe: '/usr/sbin/sshd', facility: 'authpriv', _UID: '0' } });
    expect(r[2].fields.MESSAGE).toBeUndefined(); // consumed into rec.message, not duplicated
    expect(r.map((x) => x.fields.seqnum)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]);
  });

  it('decodes the large compressed message and binary-encoded fields', async () => {
    for (const n of ALL) {
      const r = (await parse(n)).records;
      const crash = r.find((x) => x.app === 'myapp')!;
      expect([n, crash.level, crash.message.split('\n').length]).toEqual([n, 'crit', 41]);
      expect(crash.message).toContain('#39 0xffffffff810009c0 in frame_39+0x270');
      const blob = r.find((x) => x.app === 'backup.sh')!;
      expect([n, blob.message.startsWith('wrote 3 files\nlast: /srv/')]).toEqual([n, true]);
      expect(blob.fields.binary_fields).toBe('MESSAGE');
    }
  });

  it('runs the auth.log security rules on journal messages', async () => {
    const r = (await parse('compact-zstd.journal.gz')).records;
    expect(r.map((x) => x.fields.event).filter(Boolean)).toEqual([
      'ssh_invalid_user', 'ssh_failed', 'ssh_failed', 'ssh_failed', 'ssh_accepted', 'sudo_command', 'user_created', 'audit_login']);
    const sudo = r.find((x) => x.fields.event === 'sudo_command')!;
    expect(sudo.fields).toMatchObject({ user: 'deploy', target_user: 'root', technique: 'download_exec' });
    const [a] = bruteForce(r);
    expect(a).toMatchObject({ ip: '198.51.100.23', failures: 3 });
    expect(a.successes.map((s) => s.user)).toEqual(['deploy', 'auid=1001']);
  });

  it('parses audit events delivered through the journal with the auditd parser', async () => {
    const audit = (await parse('v249-zstd.journal.gz')).records.find((x) => x.fields.transport === 'audit')!;
    expect(audit).toMatchObject({ app: 'audit:USER_LOGIN', host: 'web1', ts: Date.parse('2024-03-01T10:05:30Z'),
      fields: { event: 'audit_login', src_ip: '198.51.100.23', serial: 210, res: 'success' } });
  });

  it('does not depend on header bookkeeping (dirty / unclosed journals)', async () => {
    const d = (await bytes('compact-zstd.journal.gz')).slice();
    // Zero n_entries, entry_array_offset and tail pointers, as in a journal whose writer crashed.
    for (const off of [136, 152, 176, 256, 264]) d.fill(0, off, off + 8);
    d[16] = 1; // state ONLINE
    expect(run(d).records).toHaveLength(13);
  });

  it('keeps going past a corrupt DATA object and stops cleanly at a corrupt object header', async () => {
    const d = (await bytes('compact-lz4.journal.gz')).slice();
    const dv = new DataView(d.buffer);
    const u64 = (o: number) => dv.getUint32(o, true) + dv.getUint32(o + 4, true) * 2 ** 32;
    // Find the LZ4-compressed DATA object and corrupt its declared size.
    let off = readHeader(d).headerSize, lz4At = -1, entries: number[] = [];
    while (off + 16 <= d.length) {
      const t = d[off], size = u64(off + 8);
      if (t === 0 && size === 0) break;
      if (t === 1 && d[off + 1] === 2) lz4At = off;
      if (t === 3) entries.push(off);
      off += Math.ceil(size / 8) * 8;
    }
    expect(lz4At).toBeGreaterThan(0);
    const bad = d.slice();
    bad[lz4At + 72] ^= 0xff; // first byte of the le64 uncompressed size
    const r1 = run(bad).records;
    expect(r1).toHaveLength(13);
    expect(r1.filter((x) => x.fields.unparsed)).toHaveLength(1);
    expect(String(r1.find((x) => x.fields.unparsed)!.fields.journal_error)).toMatch(/lz4/);

    const cut = d.slice();
    cut[entries[5]] = 0x7f; // invalid object type in the 6th entry's header
    const r2 = run(cut).records;
    expect(r2.slice(0, 5).every((x) => !x.fields.unparsed)).toBe(true);
    expect(r2).toHaveLength(6);
    expect(String(r2[5].fields.journal_error)).toMatch(/corrupt object header/);
  });

  it('is not picked for other text logs', async () => {
    const other = new TextEncoder().encode('{"time":"2024-03-01T10:00:00Z","msg":"app json log"}\n');
    expect(run(other, 'app.json').parser).not.toBe('journal');
  });
});
