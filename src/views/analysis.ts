import type { LogRecord } from '../core/types';
import { exportTime, fmtTime } from '../core/time';

export { fmtTime };

const FAIL_EVENTS = new Set(['ssh_failed', 'ssh_invalid_user', 'ssh_max_attempts', 'auth_failure', 'failed_login']);

export interface Attacker {
  ip: string;
  failures: number;
  users: Map<string, number>;
  first: number;
  last: number;
  /** Successful logins from this IP after at least one failure — possible compromise. */
  successes: { user: string; ts: number; method: string }[];
  /** Peak failures within any 60 s window. */
  peakPerMin: number;
}

export function bruteForce(records: LogRecord[]): Attacker[] {
  const by = new Map<string, Attacker & { times: number[] }>();
  const sorted = records.filter((r) => r.fields.src_ip && r.fields.event).sort((a, b) => (a.ts ?? 0) - (b.ts ?? 0));
  for (const r of sorted) {
    const ip = String(r.fields.src_ip);
    const ev = String(r.fields.event);
    const ts = r.ts ?? 0;
    if (FAIL_EVENTS.has(ev)) {
      let a = by.get(ip);
      if (!a) { a = { ip, failures: 0, users: new Map(), first: ts, last: ts, successes: [], peakPerMin: 0, times: [] }; by.set(ip, a); }
      // sshd logs both "Invalid user" and "Failed password" for one attempt; count only one.
      if (ev === 'ssh_invalid_user') continue;
      a.failures++;
      // Undated records (bad timestamps) still count, but don't set first/last seen or the rate.
      if (r.ts !== undefined) {
        if (!a.first) a.first = ts;
        a.last = ts;
        a.times.push(ts);
      }
      const u = String(r.fields.user ?? '');
      if (u) a.users.set(u, (a.users.get(u) ?? 0) + 1);
    } else if (ev === 'ssh_accepted' || ev === 'login' || ev === 'audit_login') {
      const a = by.get(ip);
      if (a && a.failures > 0) a.successes.push({ user: String(r.fields.user ?? ''), ts, method: String(r.fields.method ?? ev) });
    }
  }
  const out: Attacker[] = [];
  for (const a of by.values()) {
    if (a.failures === 0) continue;
    let peak = 0;
    for (let i = 0, j = 0; i < a.times.length; i++) {
      while (a.times[i] - a.times[j] > 60_000) j++;
      peak = Math.max(peak, i - j + 1);
    }
    const { times: _t, ...rest } = a;
    out.push({ ...rest, peakPerMin: peak });
  }
  return out.sort((x, y) => y.failures - x.failures);
}

export interface Session {
  user: string;
  line: string;
  from: string;
  start: number;
  end?: number;
  /** How the session ended: logout, still logged in, system down/crash. */
  endKind: 'logout' | 'still logged in' | 'down' | 'crash' | 'gone';
}

/** Reconstruct login sessions the way `last` does, from wtmp-style login/logout/boot records. */
export function sessions(records: LogRecord[]): { sessions: Session[]; boots: LogRecord[] } {
  const evs = records.filter((r) => ['login', 'logout', 'boot', 'shutdown'].includes(String(r.fields.event)) && r.app !== 'btmp')
    .sort((a, b) => (a.ts ?? 0) - (b.ts ?? 0) || a.i - b.i);
  const open = new Map<string, Session>();
  const out: Session[] = [];
  const boots: LogRecord[] = [];
  let sawShutdown = false;
  const closeAll = (ts: number, kind: Session['endKind']) => {
    for (const s of open.values()) { s.end = ts; s.endKind = kind; }
    open.clear();
  };
  for (const r of evs) {
    const ev = r.fields.event;
    const line = String(r.fields.line ?? '');
    const ts = r.ts ?? 0;
    if (ev === 'login') {
      const prev = open.get(line);
      if (prev) { prev.end = ts; prev.endKind = 'gone'; }
      const s: Session = { user: String(r.fields.user ?? ''), line, from: String(r.fields.remote_host ?? r.fields.src_ip ?? ''), start: ts, endKind: 'still logged in' };
      open.set(line, s);
      out.push(s);
      sawShutdown = false;
    } else if (ev === 'logout') {
      const s = open.get(line);
      if (s) { s.end = ts; s.endKind = 'logout'; open.delete(line); }
    } else if (ev === 'shutdown') {
      closeAll(ts, 'down');
      sawShutdown = true;
      boots.push(r);
    } else if (ev === 'boot') {
      closeAll(ts, sawShutdown ? 'down' : 'crash');
      sawShutdown = false;
      boots.push(r);
    }
  }
  return { sessions: out.reverse(), boots: boots.reverse() };
}

export interface Stats {
  total: number;
  first?: number;
  last?: number;
  byApp: [string, number][];
  byHost: [string, number][];
  byEvent: [string, number][];
  byLevel: [string, number][];
  /** Bucketed timeline: bucket start ms -> count */
  timeline: { start: number; size: number; counts: number[] };
}

function top(m: Map<string, number>, n = 15): [string, number][] {
  return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, n);
}

export function stats(records: LogRecord[]): Stats {
  const app = new Map<string, number>(), host = new Map<string, number>(), ev = new Map<string, number>(), lvl = new Map<string, number>();
  let first = Infinity, last = -Infinity;
  const inc = (m: Map<string, number>, k: string | undefined) => { if (k) m.set(k, (m.get(k) ?? 0) + 1); };
  for (const r of records) {
    inc(app, r.app); inc(host, r.host); inc(lvl, r.level); inc(ev, r.fields.event as string | undefined);
    if (r.ts !== undefined) { if (r.ts < first) first = r.ts; if (r.ts > last) last = r.ts; }
  }
  const BUCKETS = 60;
  const counts = new Array(BUCKETS).fill(0);
  let size = 1;
  if (first !== Infinity) {
    size = Math.max(1, Math.ceil((last - first + 1) / BUCKETS));
    for (const r of records) if (r.ts !== undefined) counts[Math.min(BUCKETS - 1, Math.floor((r.ts - first) / size))]++;
  }
  return {
    total: records.length,
    first: first === Infinity ? undefined : first,
    last: last === -Infinity ? undefined : last,
    byApp: top(app), byHost: top(host), byEvent: top(ev, 30), byLevel: top(lvl),
    timeline: { start: first === Infinity ? 0 : first, size, counts },
  };
}


export function fmtDuration(ms: number): string {
  const m = Math.floor(ms / 60000);
  const d = Math.floor(m / 1440), h = Math.floor((m % 1440) / 60), mm = m % 60;
  return `${d ? d + '+' : ''}${String(h).padStart(2, '0')}:${String(mm).padStart(2, '0')}`;
}

/* ---- export ---- */
export function toCSV(records: LogRecord[]): string {
  const keys = new Set<string>();
  for (const r of records) for (const k of Object.keys(r.fields)) keys.add(k);
  const fk = [...keys].sort();
  const esc = (v: unknown) => {
    const s = v === undefined ? '' : String(v);
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const head = ['time', 'host', 'app', 'pid', 'level', 'message', ...fk];
  const rows = records.map((r) => [exportTime(r.ts) ?? '', r.host, r.app, r.pid, r.level, r.message, ...fk.map((k) => r.fields[k])].map(esc).join(','));
  return [head.join(','), ...rows].join('\n');
}

export function toNDJSON(records: LogRecord[]): string {
  return records.map((r) => JSON.stringify({ time: exportTime(r.ts), host: r.host, app: r.app, pid: r.pid, level: r.level, message: r.message, ...r.fields })).join('\n');
}
