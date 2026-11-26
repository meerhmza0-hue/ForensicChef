import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { LogRecord } from '../src/core/types';
import { unwrap } from '../src/core/decompress';
import { baseName, pickParser } from '../src/parsers';
import { bruteForce, sessions, fmtTime } from '../src/views/analysis';
import { compileFilter } from '../src/views/filter';

const fx = (n: string) => new Uint8Array(readFileSync(new URL(`./fixtures/${n}`, import.meta.url)));
// Fixed "file mtime" (informational only; years are never inferred from it).
const MTIME = Date.UTC(2024, 2, 5);

async function parse(name: string) {
  const { data, chain } = await unwrap(fx(name));
  const fileName = baseName(name);
  const p = pickParser(data.subarray(0, 65536), fileName);
  const out: LogRecord[] = [];
  // Fixtures are from 2024; the year is supplied the way a user would set it (it is never guessed).
  p.parse(data, { fileName, lastModified: MTIME, fileId: 0, year: 2024 }, (b) => out.push(...b));
  return { parser: p.id, records: out, chain };
}

describe('detection', () => {
  it('picks the right parser', async () => {
    expect((await parse('wtmp')).parser).toBe('utmp');
    expect((await parse('btmp')).parser).toBe('utmp');
    expect((await parse('auth.log')).parser).toBe('syslog');
    expect((await parse('syslog')).parser).toBe('syslog');
    expect((await parse('wtmp.txt')).parser).toBe('plaintext');
  });
  it('strips rotation suffixes', () => {
    expect(baseName('auth.log.2.gz')).toBe('auth.log');
    expect(baseName('wtmp-20240301')).toBe('wtmp');
  });
});

describe('gzip', () => {
  it('decompresses natively and parses identically', async () => {
    const gz = await parse('auth.log.1.gz');
    const plain = await parse('auth.log');
    expect(gz.chain).toEqual(['gzip']);
    expect(gz.records.map((r) => r.raw)).toEqual(plain.records.map((r) => r.raw));
  });
});

describe('syslog', () => {
  it('parses RFC5424, ISO, PRI-prefixed 3164 and folds continuations', async () => {
    const { records: r } = await parse('syslog');
    expect(r).toHaveLength(7);
    expect(r[0]).toMatchObject({ host: 'mymachine.example.com', app: 'su', level: 'crit', ts: Date.parse('2024-03-01T08:00:00.123Z') });
    expect(r[0].fields).toMatchObject({ facility: 'auth', msgid: 'ID47' });
    expect(r[1].fields.sd).toContain('exampleSDID@32473');
    expect(r[1].message).toBe('An application event log entry');
    expect(r[2]).toMatchObject({ app: 'kernel', host: 'web1' });
    expect(r[3]).toMatchObject({ app: 'systemd', pid: 1, ts: Date.parse('2024-03-01T10:00:01.500Z') });
    expect(r[4]).toMatchObject({ app: 'myapp', level: 'notice', fields: { facility: 'user' } });
    expect(r[5].message).toBe('Call trace:\n dump_stack+0x10/0x20\n panic+0x100/0x300');
    expect(r[6].fields.unparsed).toBe(1);
  });
  it('never guesses a missing year, keeps Dec -> Jan order, and applies a user-set year', async () => {
    const { syslogParser } = await import('../src/parsers/syslog');
    const run = (year?: number) => {
      const out: LogRecord[] = [];
      syslogParser.parse(new TextEncoder().encode('Dec 31 23:59:59 h a: x\nJan  1 00:00:01 h a: y\n'),
        { fileName: 'syslog', lastModified: Date.UTC(2025, 0, 2), fileId: 0, year }, (b) => out.push(...b));
      return out;
    };
    const unknown = run();
    expect(unknown.map((r) => fmtTime(r.ts))).toEqual(['????-12-31 23:59:59', '????+1-01-01 00:00:01']);
    expect(unknown[0].ts!).toBeLessThan(unknown[1].ts!);
    expect(run(2024).map((r) => fmtTime(r.ts))).toEqual(['2024-12-31 23:59:59', '2025-01-01 00:00:01']);
  });
});

describe('auth.log security events', () => {
  it('extracts events and fields', async () => {
    const { records } = await parse('auth.log');
    const ev = records.map((r) => r.fields.event);
    expect(ev).toEqual([
      'ssh_invalid_user', 'ssh_failed', 'ssh_failed', 'ssh_failed', 'ssh_max_attempts', 'ssh_preauth_disconnect',
      'ssh_accepted', 'ssh_accepted', 'session_opened', 'sudo_command', 'sudo_failed', 'sudo_denied', 'su_session',
      'auth_failure', 'user_created', 'group_member_added', 'password_changed', 'session_closed', 'session_opened',
    ]);
    expect(records[1].fields).toMatchObject({ user: 'admin', src_ip: '198.51.100.23', port: 51234, invalid_user: 1, method: 'password' });
    expect(records[9].fields).toMatchObject({ user: 'alice', target_user: 'root', command: '/usr/bin/apt update', tty: 'pts/0' });
    expect(records[10].fields).toMatchObject({ user: 'eve', attempts: 3 });
    expect(records[12].fields).toMatchObject({ user: 'alice', target_user: 'root' });
    expect(records[13].fields).toMatchObject({ user: 'eve', service: 'sudo' });
    expect(records[13].fields.src_ip).toBeUndefined();
    expect(records[14].fields).toMatchObject({ user: 'backdoor', uid: 1337 });
    expect(records[15].fields).toMatchObject({ user: 'backdoor', group: 'sudo' });
  });
  it('flags brute force followed by success', async () => {
    const { records } = await parse('auth.log');
    const [a] = bruteForce(records);
    expect(a.ip).toBe('198.51.100.23');
    expect(a.failures).toBe(4); // 3 failed passwords + max attempts; "Invalid user" not double counted
    expect([...a.users.keys()].sort()).toEqual(['admin', 'root']);
    expect(a.successes).toEqual([expect.objectContaining({ user: 'deploy', method: 'publickey' })]);
    expect(a.peakPerMin).toBe(4);
  });
});

describe('wtmp', () => {
  it('decodes records like utmpdump', async () => {
    const { records } = await parse('wtmp');
    expect(records).toHaveLength(8);
    expect(records[2].fields).toMatchObject({ event: 'login', user: 'alice', line: 'pts/0', src_ip: '203.0.113.7', remote_host: '203.0.113.7' });
    expect(records[2].ts).toBe(Date.parse('2024-03-01T09:15:00.123Z'));
    expect(records[5].fields.src_ip).toBe('2001:db8::42');
    expect(records[0].fields).toMatchObject({ event: 'boot', user: 'reboot' });
  });
  it('reconstructs sessions matching `last`', async () => {
    const { records } = await parse('wtmp');
    const { sessions: s, boots } = sessions(records);
    const show = s.map((x) => `${x.user} ${x.line} ${fmtTime(x.start)} ${x.endKind} ${x.end ? fmtTime(x.end) : ''}`.trim());
    // Same as `last -f wtmp` output
    expect(show).toEqual([
      'alice pts/0 2024-03-02 07:30:00 still logged in',
      'bob pts/1 2024-03-01 12:00:00 crash 2024-03-02 07:00:00',
      'root tty1 2024-03-01 09:20:00 crash 2024-03-02 07:00:00',
      'alice pts/0 2024-03-01 09:15:00 logout 2024-03-01 11:45:30',
    ]);
    expect(boots).toHaveLength(2);
  });
  it('marks btmp records as failed logins', async () => {
    const { records } = await parse('btmp');
    expect(records.map((r) => r.fields.event)).toEqual(['failed_login', 'failed_login']);
    expect(bruteForce(records)[0]).toMatchObject({ ip: '198.51.100.23', failures: 2 });
  });
});

describe('filter', () => {
  it('supports fields, negation, regex, phrases', async () => {
    const { records } = await parse('auth.log');
    const n = (q: string) => records.filter(compileFilter(q).pred).length;
    expect(n('app:sshd')).toBe(10);
    expect(n('event:ssh_failed ip:198.51')).toBe(3);
    expect(n('user:=root')).toBe(5); // 4 ssh + cron session
    expect(n('app:sudo -event:sudo_command')).toBe(3);
    expect(n('/useradd|usermod/')).toBe(2);
    expect(n('"session opened"')).toBe(3);
    expect(n('after:2024-03-01T10:00 before:2024-03-01T10:01')).toBe(6);
    expect(n('after:2024-03-01T12:00')).toBe(1);
    expect(compileFilter('after:yesterday').error).toBeTruthy();
    expect(compileFilter('/(/').error).toBeTruthy();
  });
});
