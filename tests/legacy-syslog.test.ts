import { describe, expect, it } from 'vitest';
import { syslogParser } from '../src/parsers/syslog';
import { bruteForce, fmtTime } from '../src/views/analysis';
import type { LogRecord } from '../src/core/types';

// Pre-2006 sysklogd / Linux-PAM style (RHEL 3/4, Fedora Core). Synthetic: documentation IPs and made-up hosts.
const LINES = [
  'Mar 04 15:16:01 box sshd(pam_unix)[1939]: check pass; user unknown',
  'Mar 04 15:16:01 box sshd(pam_unix)[1939]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=203.0.113.4 ',
  'Mar 04 15:16:03 box sshd(pam_unix)[1940]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=host-7.example.net  user=root',
  'Mar 04 15:20:00 box sshd(pam_unix)[1950]: session opened for user test by (uid=508)',
  'Mar  5 04:06:18 box su(pam_unix)[2141]: session opened for user cyrus by (uid=0)',
  'Mar  5 04:06:19 box su(pam_unix)[2141]: session closed for user cyrus',
  'Mar  5 08:06:15 box  -- root[2421]: ROOT LOGIN ON tty2',
  'Mar  5 08:06:15 box login(pam_unix)[2421]: session opened for user root by LOGIN(uid=0)',
  'Mar  6 04:04:31 box syslogd 1.4.1: restart.',
  'Mar  6 07:07:00 box ftpd[2311]: connection from 198.51.100.9 (scan.example.org) at Sat Mar  6 07:07:00 2004 ',
  'Mar  6 07:07:05 box ftpd[2312]: ANONYMOUS FTP LOGIN FROM 198.51.100.9,  (anonymous)',
  'Mar  6 09:00:00 box klogind[2400]: Authentication failed from 192.0.2.77 (192.0.2.77): Permission denied in replay cache code ',
  'Mar  6 09:00:01 box klogind[2401]: Kerberos authentication failed ',
  'Mar 00 03:40:59 box ftpd[8829]: connection from 192.0.2.1 () at Mon Mar 00 03:40:59 2004 ',
];

function parse(lines: string[]): LogRecord[] {
  const out: LogRecord[] = [];
  syslogParser.parse(new TextEncoder().encode(lines.join('\n')), { fileName: 'messages', lastModified: Date.UTC(2004, 5, 1), fileId: 1 }, (b) => out.push(...b));
  return out;
}

describe('legacy syslog / PAM formats', () => {
  const r = parse(LINES);
  it('extracts events and fields', () => {
    expect(r.map((x) => x.fields.event)).toEqual([
      'auth_unknown_user', 'auth_failure', 'auth_failure', 'session_opened', 'su_session', 'session_closed', 'root_login',
      'session_opened', 'syslog_restart', 'ftp_connection', 'ftp_anonymous_login', 'auth_failure', 'auth_failure', 'ftp_connection',
    ]);
    expect(r[0].fields.service).toBe('sshd');
    expect(r[1].fields).toMatchObject({ src_ip: '203.0.113.4', service: 'sshd' });
    expect(r[2].fields).toMatchObject({ src_ip: 'host-7.example.net', user: 'root' });
    expect(r[3].fields).toMatchObject({ user: 'test', by: 'uid=508' });
    expect(r[4].fields).toMatchObject({ target_user: 'cyrus', user: 'uid=0' });
    expect(r[6]).toMatchObject({ app: 'login', pid: 2421, fields: { user: 'root', tty: 'tty2' } });
    expect(r[7].fields).toMatchObject({ user: 'root', by: 'LOGIN', service: 'login' });
    expect(r[8]).toMatchObject({ app: 'syslogd', fields: { version: '1.4.1' } });
    expect(r[9].fields).toMatchObject({ src_ip: '198.51.100.9', remote_host: 'scan.example.org' });
    expect(r[11].fields).toMatchObject({ src_ip: '192.0.2.77', service: 'klogin' });
  });

  it('flags impossible dates instead of shifting them into another month', () => {
    const bad = r.at(-1)!;
    expect(bad.ts).toBeUndefined();
    expect(bad.fields.bad_timestamp).toBe('Mar 00 03:40:59');
    // No year in the log and none set: shown as ????, never guessed from the file date.
    expect(fmtTime(r[0].ts)).toBe('????-03-04 15:16:01');
  });

  it('feeds the brute-force view', () => {
    const ips = bruteForce(r).map((a) => a.ip).sort();
    expect(ips).toEqual(['192.0.2.77', '203.0.113.4', 'host-7.example.net']);
  });
});

describe('year-less times', async () => {
  const { exportTime, parseTimeTerm, timeTerm, isYearless, YearlessClock } = await import('../src/core/time');
  const { compileFilter } = await import('../src/views/filter');
  const c = new YearlessClock();
  const t = c.stamp(1, 29, 8, 0, 0); // Feb 29 must be valid without a year

  it('formats and exports without inventing a year', () => {
    expect(isYearless(t)).toBe(true);
    expect(fmtTime(t)).toBe('????-02-29 08:00:00');
    expect(exportTime(t)).toBe('--02-29T08:00:00Z');
    expect(exportTime(Date.UTC(2024, 1, 29, 8))).toBe('2024-02-29T08:00:00.000Z');
    expect(isYearless(Date.UTC(2024, 1, 29))).toBe(false);
  });

  it('round-trips through timeline filter terms', () => {
    expect(timeTerm(t)).toBe('????-02-29T08:00:00');
    expect(parseTimeTerm(timeTerm(t))).toBe(t);
    const recs = [{ i: 0, file: 0, ts: t, message: 'x', raw: 'x', fields: {} }, { i: 1, file: 0, ts: t + 3600_000, message: 'y', raw: 'y', fields: {} }];
    const f = compileFilter(`after:${timeTerm(t)} before:????-02-29T08:30`);
    expect(f.error).toBeFalsy();
    expect(recs.filter((r) => f.pred(r)).map((r) => r.message)).toEqual(['x']);
  });
});
