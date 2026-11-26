import type { LogRecord, ParserPlugin } from '../core/types';
import { headText, lines, textRatio } from '../core/text';
import { enrichSecurity } from './security';

const MONTHS: Record<string, number> = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
const SEVERITY = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug'];
const FACILITY = ['kern', 'user', 'mail', 'daemon', 'auth', 'syslog', 'lpr', 'news', 'uucp', 'cron', 'authpriv', 'ftp',
  'ntp', 'security', 'console', 'solaris-cron', 'local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6', 'local7'];

// <PRI>? Mmm dd hh:mm:ss host rest
const RE_3164 = /^(?:<(\d{1,3})>)?([A-Z][a-z]{2}) {1,2}(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\S+) ?(.*)$/;
// <PRI>? ISO-8601 host rest   (rsyslog RFC3339 / high-precision format)
const RE_ISO = /^(?:<(\d{1,3})>)?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?) (\S+) ?(.*)$/;
// <PRI>1 TS HOST APP PROCID MSGID [SD] MSG
const RE_5424 = /^<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|(?:\[(?:[^\]\\]|\\.)*\])+) ?(.*)$/;
// tag[pid]: msg   |  tag: msg
const RE_TAG = /^([^\s:[]{1,64})(?:\[(\d+)\])?: ?(.*)$/;

export function parseIso(s: string): number | undefined {
  let t = s.replace(' ', 'T');
  if (/[+-]\d{4}$/.test(t)) t = t.slice(0, -2) + ':' + t.slice(-2);
  // No zone given: treat as UTC so displayed time equals the written time.
  if (!/(Z|[+-]\d{2}:\d{2})$/.test(t)) t += 'Z';
  // JS Date handles at most millisecond precision.
  t = t.replace(/(\.\d{3})\d+/, '$1');
  const v = Date.parse(t);
  return Number.isNaN(v) ? undefined : v;
}

function applyPri(rec: LogRecord, pri: string | undefined) {
  if (pri === undefined) return;
  const p = +pri;
  rec.level = SEVERITY[p & 7];
  rec.fields.facility = FACILITY[p >> 3] ?? String(p >> 3);
}

function applyTag(rec: LogRecord, rest: string) {
  const m = RE_TAG.exec(rest);
  if (m) {
    rec.app = m[1];
    if (m[2]) rec.pid = +m[2];
    rec.message = m[3];
  } else {
    rec.message = rest;
  }
}

/** Infers the year for year-less RFC 3164 stamps from the file's modification time. */
export class YearInference {
  private year: number;
  private limit: number;
  constructor(lastModified: number) {
    const d = new Date(lastModified || Date.now());
    this.year = d.getUTCFullYear();
    this.limit = d.getTime() + 2 * 86400_000;
  }
  stamp(mon: number, day: number, h: number, mi: number, s: number): number {
    let t = Date.UTC(this.year, mon, day, h, mi, s);
    // A stamp "after" the file was last written must belong to the previous year.
    if (t > this.limit) t = Date.UTC(this.year - 1, mon, day, h, mi, s);
    return t;
  }
}

export function parseSyslogLine(line: string, rec: LogRecord, years: YearInference): boolean {
  let m: RegExpExecArray | null;
  if ((m = RE_5424.exec(line))) {
    applyPri(rec, m[1]);
    rec.ts = m[2] === '-' ? undefined : parseIso(m[2]);
    if (m[3] !== '-') rec.host = m[3];
    if (m[4] !== '-') rec.app = m[4];
    if (m[5] !== '-' && /^\d+$/.test(m[5])) rec.pid = +m[5];
    if (m[6] !== '-') rec.fields.msgid = m[6];
    if (m[7] !== '-') rec.fields.sd = m[7];
    rec.message = m[8].replace(/^﻿/, '');
    return true;
  }
  if ((m = RE_ISO.exec(line))) {
    applyPri(rec, m[1]);
    rec.ts = parseIso(m[2]);
    rec.host = m[3];
    applyTag(rec, m[4]);
    return true;
  }
  if ((m = RE_3164.exec(line)) && m[2] in MONTHS) {
    applyPri(rec, m[1]);
    rec.ts = years.stamp(MONTHS[m[2]], +m[3], +m[4], +m[5], +m[6]);
    rec.host = m[7];
    applyTag(rec, m[8]);
    return true;
  }
  return false;
}

export const syslogParser: ParserPlugin = {
  id: 'syslog',
  name: 'Syslog / auth.log',
  detect(head, fileName) {
    if (textRatio(head) < 0.9) return 0;
    const sample = headText(head).slice(0, 200);
    if (!sample.length) return 0;
    const dummy = new YearInference(Date.now());
    let hits = 0;
    for (const l of sample) {
      const r: LogRecord = { i: 0, file: 0, message: '', raw: l, fields: {} };
      if (parseSyslogLine(l, r, dummy)) hits++;
    }
    let score = hits / sample.length;
    if (/(syslog|auth|secure|messages|kern|daemon|cron|mail)/i.test(fileName)) score = Math.min(1, score + 0.05);
    return score;
  },
  parse(data, ctx, emit) {
    const years = new YearInference(ctx.lastModified);
    let batch: LogRecord[] = [];
    let i = 0;
    let prev: LogRecord | undefined;
    for (const line of lines(data)) {
      if (!line) continue;
      const rec: LogRecord = { i, file: ctx.fileId, message: line, raw: line, fields: {} };
      if (parseSyslogLine(line, rec, years)) {
        enrichSecurity(rec);
      } else if (prev && /^\s/.test(line)) {
        // Continuation line (e.g. multi-line kernel or Java output): fold into previous record.
        prev.message += '\n' + line;
        prev.raw += '\n' + line;
        continue;
      } else {
        rec.fields.unparsed = 1;
      }
      batch.push(rec);
      prev = rec;
      i++;
      if (batch.length >= 5000) { emit(batch); batch = []; prev = undefined; }
    }
    if (batch.length) emit(batch);
  },
};
