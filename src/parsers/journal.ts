import { decompress as unzstd } from 'fzstd';
import type { LogRecord, ParserPlugin } from '../core/types';
import { systemdLz4 } from '../core/lz4';
import { headText, lines } from '../core/text';
import { unxz } from '../core/xz';
import { auditRecord } from './auditd';
import { enrichSecurity } from './security';

/**
 * systemd journal, in three forms:
 *   binary   *.journal / *.journal~   (journal-file-format: regular and compact layouts,
 *                                      DATA objects compressed with XZ, LZ4 or ZSTD)
 *   json     journalctl -o json / json-seq
 *   export   journalctl -o export     (binary-safe KEY=VALUE blocks)
 * The binary reader walks every object in the file instead of following the entry arrays,
 * so it still recovers entries from journals that were not closed cleanly ("dirty", *.journal~).
 */

const SEVERITY = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug'];
const FACILITY = ['kern', 'user', 'mail', 'daemon', 'auth', 'syslog', 'lpr', 'news', 'uucp', 'cron', 'authpriv', 'ftp',
  'ntp', 'security', 'console', 'solaris-cron', 'local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6', 'local7'];

/** Journal fields mapped onto LogRecord itself, or renamed to the short names used app-wide. */
const RENAME: Record<string, string> = {
  _SYSTEMD_UNIT: 'unit', _BOOT_ID: 'boot_id', _TRANSPORT: 'transport', _EXE: 'exe', _CMDLINE: 'cmdline', _COMM: 'comm',
  _MACHINE_ID: 'machine_id', _SYSTEMD_USER_UNIT: 'user_unit',
};
const CONSUMED = new Set(['MESSAGE', '_HOSTNAME', 'PRIORITY', 'SYSLOG_IDENTIFIER', 'SYSLOG_PID', '_PID', 'SYSLOG_FACILITY',
  '__CURSOR', '__REALTIME_TIMESTAMP', '__MONOTONIC_TIMESTAMP', '__SEQNUM', '__SEQNUM_ID']);

const utf8 = new TextDecoder('utf-8', { fatal: false });
const ascii = new TextDecoder('latin1');

interface Entry {
  /** Fields in file order; a key may repeat (journald allows multi-valued fields). */
  fields: [string, string][];
  realtimeUs?: number;
  seqnum?: number;
  binary?: string[];
  error?: string;
}

const pad2 = (n: number) => String(n).padStart(2, '0');
function shortIso(ts: number | undefined): string {
  if (ts === undefined) return '-';
  const d = new Date(ts);
  return `${d.getUTCFullYear()}-${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())}T${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())}+00:00`;
}

/** Turn one journal entry into a LogRecord shaped like the syslog parser's output. */
function toRecord(e: Entry, i: number, fileId: number): LogRecord {
  const f = new Map<string, string>();
  for (const [k, v] of e.fields) f.set(k, f.has(k) ? `${f.get(k)}\n${v}` : v);
  const realtime = e.realtimeUs ?? (f.has('__REALTIME_TIMESTAMP') ? +f.get('__REALTIME_TIMESTAMP')! : undefined);
  const ts = realtime !== undefined && Number.isFinite(realtime) ? Math.floor(realtime / 1000) : undefined;
  const message = f.get('MESSAGE') ?? '';
  const host = f.get('_HOSTNAME');
  const pidS = f.get('SYSLOG_PID') ?? f.get('_PID');
  const transport = f.get('_TRANSPORT');

  // Kernel audit events land in the journal when auditd is not running: reuse the audit parser.
  if (transport === 'audit' && f.has('_AUDIT_TYPE_NAME')) {
    const type = f.get('_AUDIT_TYPE_NAME')!;
    const body = message.startsWith(type + ' ') ? message.slice(type.length + 1) : message;
    const sec = ts === undefined ? '0.000' : (ts / 1000).toFixed(3);
    const rec = auditRecord(`type=${type} msg=audit(${sec}:${f.get('_AUDIT_ID') ?? 0}): ${body}`, i, fileId);
    rec.host = host;
    rec.raw = `${shortIso(ts)} ${host ?? '-'} audit[${pidS ?? ''}]: ${message}`;
    rec.fields.transport = 'audit';
    if (f.has('_BOOT_ID')) rec.fields.boot_id = f.get('_BOOT_ID')!;
    const seq = e.seqnum ?? (f.has('__SEQNUM') ? +f.get('__SEQNUM')! : undefined);
    if (seq !== undefined) rec.fields.seqnum = seq;
    return rec;
  }

  const fields: LogRecord['fields'] = {};
  for (const [k, v] of f) {
    if (CONSUMED.has(k)) continue;
    fields[RENAME[k] ?? k] = v;
  }
  const fac = f.get('SYSLOG_FACILITY');
  if (fac !== undefined) fields.facility = FACILITY[+fac] ?? fac;
  if (e.seqnum !== undefined) fields.seqnum = e.seqnum;
  else if (f.has('__SEQNUM')) fields.seqnum = +f.get('__SEQNUM')!;
  if (e.binary?.length) fields.binary_fields = e.binary.join(',');
  if (e.error) { fields.journal_error = e.error; fields.unparsed = 1; }

  const app = f.get('SYSLOG_IDENTIFIER') ?? f.get('_COMM') ?? (transport === 'kernel' ? 'kernel' : undefined);
  const prio = f.get('PRIORITY');
  const rec: LogRecord = {
    i, file: fileId, ts, host, app,
    pid: pidS && /^\d+$/.test(pidS) ? +pidS : undefined,
    level: prio !== undefined ? SEVERITY[+prio] : undefined,
    message,
    raw: `${shortIso(ts)} ${host ?? '-'} ${app ?? '-'}${pidS ? `[${pidS}]` : ''}: ${message}`,
    fields,
  };
  enrichSecurity(rec);
  return rec;
}

/** A field value as text; binary values are decoded lossily and remembered as binary. */
function valueText(v: Uint8Array): { text: string; binary: boolean } {
  for (let k = 0; k < v.length; k++) {
    const c = v[k];
    if (c < 0x20 && c !== 0x09 && c !== 0x0a) return { text: utf8.decode(v), binary: true };
  }
  const text = utf8.decode(v);
  return { text, binary: text.includes('�') };
}

/* ------------------------------------------------------------------ binary journal */

const SIGNATURE = [0x4c, 0x50, 0x4b, 0x53, 0x48, 0x48, 0x52, 0x48]; // "LPKSHHRH"
const INCOMPAT_COMPACT = 1 << 4;
const OBJ_DATA = 1, OBJ_ENTRY = 3, OBJ_MAX = 7;
const COMPRESSED_XZ = 1, COMPRESSED_LZ4 = 2, COMPRESSED_ZSTD = 4;
const MAX_FIELD = 64 << 20;

export interface JournalHeader {
  compact: boolean;
  incompatible: number;
  state: number;
  headerSize: number;
  arenaEnd: number;
  nEntries: number;
}

function u64(dv: DataView, off: number): number {
  return dv.getUint32(off, true) + dv.getUint32(off + 4, true) * 2 ** 32;
}

export function readHeader(data: Uint8Array): JournalHeader {
  if (data.length < 208 || SIGNATURE.some((b, k) => data[k] !== b)) throw new Error('not a systemd journal file');
  const dv = new DataView(data.buffer, data.byteOffset, data.length);
  const incompatible = dv.getUint32(12, true);
  const headerSize = u64(dv, 88);
  const arenaSize = u64(dv, 96);
  return {
    compact: (incompatible & INCOMPAT_COMPACT) !== 0,
    incompatible,
    state: data[16],
    headerSize,
    arenaEnd: Math.min(data.length, headerSize + arenaSize),
    nEntries: u64(dv, 152),
  };
}

function decompressField(payload: Uint8Array, flags: number): Uint8Array {
  if (flags & COMPRESSED_ZSTD) {
    const out = unzstd(payload);
    if (out.length > MAX_FIELD) throw new Error('zstd field exceeds size limit');
    return out;
  }
  if (flags & COMPRESSED_LZ4) return systemdLz4(payload, MAX_FIELD);
  if (flags & COMPRESSED_XZ) return unxz(payload, MAX_FIELD);
  return payload;
}

function* binaryEntries(data: Uint8Array): Generator<Entry> {
  const h = readHeader(data);
  const dv = new DataView(data.buffer, data.byteOffset, data.length);
  const dataPayload = h.compact ? 72 : 64;
  const itemSize = h.compact ? 4 : 16;
  const cache = new Map<number, { k: string; v: string; bin: boolean } | Error>();

  const readData = (off: number) => {
    let c = cache.get(off);
    if (c) return c;
    try {
      if (off < h.headerSize || off + dataPayload > h.arenaEnd || off % 8) throw new Error(`bad DATA offset ${off}`);
      const type = data[off];
      const size = u64(dv, off + 8);
      if (type !== OBJ_DATA || size < dataPayload || off + size > h.arenaEnd) throw new Error(`object at ${off} is not a DATA object`);
      const raw = decompressField(data.subarray(off + dataPayload, off + size), data[off + 1]);
      const eq = raw.indexOf(0x3d); // '='
      if (eq <= 0) throw new Error(`DATA at ${off} has no field name`);
      const { text, binary } = valueText(raw.subarray(eq + 1));
      c = { k: ascii.decode(raw.subarray(0, eq)), v: text, bin: binary };
    } catch (err) {
      c = err instanceof Error ? err : new Error(String(err));
    }
    cache.set(off, c);
    return c;
  };

  let off = h.headerSize;
  while (off + 16 <= h.arenaEnd) {
    const type = data[off];
    const size = u64(dv, off + 8);
    if (type === 0 && size === 0) break; // unwritten space at the end of the arena
    if (type === 0 || type > OBJ_MAX || size < 16 || off + size > h.arenaEnd) {
      yield { fields: [], error: `corrupt object header at offset ${off} (type ${type}, size ${size}); stopped reading` };
      return;
    }
    if (type === OBJ_ENTRY && size >= 64) {
      const e: Entry = { fields: [], seqnum: u64(dv, off + 16), realtimeUs: u64(dv, off + 24) };
      const n = Math.floor((size - 64) / itemSize);
      const errors: string[] = [];
      for (let k = 0; k < n; k++) {
        const p = off + 64 + k * itemSize;
        const d = readData(h.compact ? dv.getUint32(p, true) : u64(dv, p));
        if (d instanceof Error) { errors.push(d.message); continue; }
        e.fields.push([d.k, d.v]);
        if (d.bin) (e.binary ??= []).push(d.k);
      }
      if (errors.length) e.error = errors.join('; ');
      yield e;
    }
    off += Math.ceil(size / 8) * 8;
  }
}

/* ------------------------------------------------------------------ export format */

function* exportEntries(data: Uint8Array): Generator<Entry> {
  const dv = new DataView(data.buffer, data.byteOffset, data.length);
  let p = 0;
  let e: Entry = { fields: [] };
  while (p < data.length) {
    let nl = data.indexOf(0x0a, p);
    if (nl < 0) nl = data.length;
    if (nl === p) { // blank line ends the entry
      if (e.fields.length) yield e;
      e = { fields: [] };
      p++;
      continue;
    }
    const line = data.subarray(p, nl);
    const eq = line.indexOf(0x3d);
    if (eq > 0) {
      const v = valueText(line.subarray(eq + 1));
      e.fields.push([ascii.decode(line.subarray(0, eq)), v.text]);
      p = nl + 1;
    } else {
      // Binary field: "KEY\n" + le64 length + raw bytes + "\n"
      const key = ascii.decode(line);
      const lenOff = nl + 1;
      if (lenOff + 8 > data.length) { e.error = `truncated binary field ${key}`; break; }
      const len = u64(dv, lenOff);
      const start = lenOff + 8;
      if (start + len > data.length) { e.error = `truncated binary field ${key}`; break; }
      e.fields.push([key, valueText(data.subarray(start, start + len)).text]);
      (e.binary ??= []).push(key);
      p = start + len + 1;
    }
  }
  if (e.fields.length) yield e;
}

/* ------------------------------------------------------------------ JSON format */

function jsonValue(v: unknown): { text: string; binary: boolean } {
  if (typeof v === 'string') return { text: v, binary: false };
  if (v === null || v === undefined) return { text: '', binary: false };
  // journalctl writes non-UTF-8 / control-character values as an array of byte values.
  if (Array.isArray(v) && v.every((x) => typeof x === 'number')) return valueText(Uint8Array.from(v as number[]));
  return { text: String(v), binary: false };
}

function* jsonEntries(data: Uint8Array): Generator<Entry> {
  for (const raw of lines(data)) {
    const line = raw.replace(/^\x1e/, '').trim(); // json-seq record separator
    if (!line) continue;
    let o: Record<string, unknown>;
    try { o = JSON.parse(line); } catch { yield { fields: [['MESSAGE', line]], error: 'invalid JSON line' }; continue; }
    const e: Entry = { fields: [] };
    for (const [k, v] of Object.entries(o)) {
      // Multi-valued fields are arrays of values (each a string or a byte array).
      const vals = Array.isArray(v) && !v.every((x) => typeof x === 'number') ? v : [v];
      for (const x of vals) {
        const t = jsonValue(x);
        e.fields.push([k, t.text]);
        if (t.binary) (e.binary ??= []).push(k);
      }
    }
    yield e;
  }
}

/* ------------------------------------------------------------------ plugin */

type Form = 'binary' | 'json' | 'export';

function formOf(head: Uint8Array): Form | undefined {
  if (head.length >= 8 && SIGNATURE.every((b, k) => head[k] === b)) return 'binary';
  const first = headText(head, 4096).slice(0, 5);
  if (!first.length) return undefined;
  const l0 = first[0].replace(/^\x1e/, '');
  if (l0.startsWith('{') && /"(__REALTIME_TIMESTAMP|__CURSOR|_BOOT_ID)"\s*:/.test(l0)) return 'json';
  if (/^__(CURSOR|REALTIME_TIMESTAMP|MONOTONIC_TIMESTAMP|SEQNUM)=/.test(first[0]) && first.filter((l) => /^[A-Z_][A-Z0-9_]*=/.test(l)).length >= 3) return 'export';
  return undefined;
}

export const journalParser: ParserPlugin = {
  id: 'journal',
  name: 'systemd journal (.journal / json / export)',
  detect(head) {
    return formOf(head) ? 1 : 0;
  },
  parse(data, ctx, emit) {
    const form = formOf(data.subarray(0, 65536));
    const gen = form === 'binary' ? binaryEntries(data) : form === 'export' ? exportEntries(data) : jsonEntries(data);
    let batch: LogRecord[] = [];
    let i = 0;
    for (const e of gen) {
      batch.push(toRecord(e, i++, ctx.fileId));
      if (batch.length >= 5000) { emit(batch); batch = []; }
    }
    if (batch.length) emit(batch);
  },
};
