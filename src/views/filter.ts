import type { LogRecord } from '../core/types';

/**
 * Query language (space-separated terms, all must match):
 *   word            substring match on raw line (case-insensitive)
 *   "two words"     phrase
 *   field:value     field match; value substring, e.g. app:sshd user:root event:ssh_failed
 *   field:=value    exact field match
 *   /regex/         regex on raw line
 *   after:TIME      records at/after TIME (UTC; "2024-03-01", "2024-03-01T10:00", ...)
 *   before:TIME     records strictly before TIME
 *   -term           negate any of the above
 * Fields: app, host, pid, level, message, plus any extracted field (user, src_ip, event, ...).
 * Alias: ip -> src_ip
 */
type Pred = (r: LogRecord) => boolean;

const ALIAS: Record<string, string> = { ip: 'src_ip', program: 'app', tag: 'app', msg: 'message', severity: 'level' };

function getField(r: LogRecord, name: string): string | undefined {
  switch (name) {
    case 'app': return r.app;
    case 'host': return r.host;
    case 'pid': return r.pid === undefined ? undefined : String(r.pid);
    case 'level': return r.level;
    case 'message': return r.message;
    case 'raw': return r.raw;
  }
  const v = r.fields[name];
  return v === undefined ? undefined : String(v);
}

function tokenize(q: string): string[] {
  const out: string[] = [];
  const re = /(-?)(?:(\w+):(=?)"([^"]*)"|"([^"]*)"|\/((?:[^/\\]|\\.)+)\/([i]?)|(\S+))/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(q))) out.push(m[0]);
  return out;
}

function parseTime(s: string): number | undefined {
  const m = /^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2})(?::(\d{2})(?::(\d{2}))?)?)?$/.exec(s.replace(/^"|"$/g, ''));
  if (!m) return undefined;
  return Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] ?? 0), +(m[5] ?? 0), +(m[6] ?? 0));
}

/** Format a timestamp for an after:/before: term (second precision, UTC). */
export function timeTerm(ts: number): string {
  return new Date(ts).toISOString().slice(0, 19);
}

export interface CompiledFilter { pred: Pred; error?: string; empty: boolean }

export function compileFilter(q: string): CompiledFilter {
  const preds: Pred[] = [];
  try {
    for (let tok of tokenize(q.trim())) {
      let neg = false;
      if (tok.startsWith('-') && tok.length > 1) { neg = true; tok = tok.slice(1); }
      let p: Pred;
      const rx = /^\/(.+)\/(i?)$/.exec(tok);
      const fm = /^(\w+):(=?)(.*)$/.exec(tok);
      if (rx) {
        const re = new RegExp(rx[1], rx[2] || 'i');
        p = (r) => re.test(r.raw);
      } else if (fm && (fm[1] === 'after' || fm[1] === 'before')) {
        const t = parseTime(fm[3]);
        if (t === undefined) throw new Error(`Bad time "${fm[3]}"`);
        p = fm[1] === 'after' ? (r) => r.ts !== undefined && r.ts >= t : (r) => r.ts !== undefined && r.ts < t;
      } else if (fm && fm[3] !== '') {
        const name = ALIAS[fm[1]] ?? fm[1];
        const exact = fm[2] === '=';
        const val = fm[3].replace(/^"|"$/g, '').toLowerCase();
        p = (r) => {
          const v = getField(r, name);
          if (v === undefined) return false;
          return exact ? v.toLowerCase() === val : v.toLowerCase().includes(val);
        };
      } else {
        const val = tok.replace(/^"|"$/g, '').toLowerCase();
        if (!val) continue;
        p = (r) => r.raw.toLowerCase().includes(val);
      }
      preds.push(neg ? (r) => !p(r) : p);
    }
  } catch (e) {
    return { pred: () => true, error: e instanceof Error ? e.message : String(e), empty: true };
  }
  return { pred: (r) => preds.every((p) => p(r)), empty: preds.length === 0 };
}
