import type { LogRecord, ParserPlugin } from '../core/types';

/**
 * /var/log/lastlog: a sparse array of `struct lastlog` indexed by UID (x86-64 / ARM64, little-endian):
 *   0 ll_time i32 | 4 ll_line[32] | 36 ll_host[256]   = 292 bytes
 * Only the most recent login per UID survives, so this is the place to spot a login that was
 * wiped from wtmp. Usernames are not stored: load /etc/passwd alongside to resolve them.
 */
export const LASTLOG_SIZE = 292;
const dec = new TextDecoder('utf-8', { fatal: false });

function cstr(b: Uint8Array, off: number, len: number): string {
  let end = off;
  while (end < off + len && b[end] !== 0) end++;
  return dec.decode(b.subarray(off, end)).trim();
}

const isIp = (s: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(s) || /^[0-9a-f:]+:[0-9a-f:]*$/i.test(s);

export const lastlogParser: ParserPlugin = {
  id: 'lastlog',
  name: 'lastlog (binary)',
  detect(head, fileName) {
    if (!/(^|[/.])lastlog$/i.test(fileName)) return 0;
    if (head.length < LASTLOG_SIZE) return 0;
    const dv = new DataView(head.buffer, head.byteOffset, head.length);
    const n = Math.floor(head.length / LASTLOG_SIZE);
    let ok = 0;
    for (let k = 0; k < n; k++) {
      const t = dv.getInt32(k * LASTLOG_SIZE, true);
      if (t === 0 || (t > 631152000 && t < 2147483647)) ok++;
    }
    return ok / n > 0.95 ? 1 : 0;
  },
  parse(data, ctx, emit) {
    const dv = new DataView(data.buffer, data.byteOffset, data.length);
    const count = Math.floor(data.length / LASTLOG_SIZE);
    let batch: LogRecord[] = [];
    for (let uid = 0; uid < count; uid++) {
      const off = uid * LASTLOG_SIZE;
      const t = dv.getInt32(off, true);
      if (t === 0) continue;
      const line = cstr(data, off + 4, 32);
      const host = cstr(data, off + 36, 256);
      const fields: LogRecord['fields'] = { event: 'last_login', uid, line };
      if (host) { fields.remote_host = host; if (isIp(host)) fields.src_ip = host; }
      batch.push({
        i: uid, file: ctx.fileId, ts: t * 1000, app: 'lastlog',
        message: `uid ${uid} last logged in on ${line || '?'}${host ? ` from ${host}` : ''}`,
        raw: `[uid ${uid}] [${line}] [${host}] [${new Date(t * 1000).toISOString()}]`, fields,
      });
      if (batch.length >= 5000) { emit(batch); batch = []; }
    }
    if (batch.length) emit(batch);
  },
};
