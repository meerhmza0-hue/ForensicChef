import type { LogRecord, ParserPlugin } from '../core/types';

/**
 * glibc `struct utmp` as written on x86_64/aarch64 Linux (384 bytes, little-endian):
 *   0 ut_type i32 | 4 ut_pid i32 | 8 ut_line[32] | 40 ut_id[4] | 44 ut_user[32]
 *  76 ut_host[256] | 332 e_termination i16 | 334 e_exit i16 | 336 ut_session i32
 * 340 tv_sec i32 | 344 tv_usec i32 | 348 ut_addr_v6[4] | 364 unused[20]
 */
export const UTMP_SIZE = 384;

export const UT_TYPES = ['EMPTY', 'RUN_LVL', 'BOOT_TIME', 'NEW_TIME', 'OLD_TIME', 'INIT_PROCESS',
  'LOGIN_PROCESS', 'USER_PROCESS', 'DEAD_PROCESS', 'ACCOUNTING'];

const dec = new TextDecoder('utf-8', { fatal: false });

function cstr(b: Uint8Array, off: number, len: number): string {
  let end = off;
  const max = off + len;
  while (end < max && b[end] !== 0) end++;
  return dec.decode(b.subarray(off, end)).trim();
}

function addr(dv: DataView, off: number): string {
  const w = [0, 1, 2, 3].map((k) => dv.getUint32(off + k * 4, false));
  if (w.every((x) => x === 0)) return '';
  if (w[1] === 0 && w[2] === 0 && w[3] === 0) {
    // IPv4 stored in the first word, network byte order
    return [24, 16, 8, 0].map((s) => (w[0] >>> s) & 255).join('.');
  }
  const parts: string[] = [];
  for (const x of w) parts.push((x >>> 16).toString(16), (x & 0xffff).toString(16));
  return parts.join(':').replace(/(^|:)0(:0)+(:|$)/, '::');
}

function plausible(b: Uint8Array, off: number): boolean {
  const dv = new DataView(b.buffer, b.byteOffset + off, UTMP_SIZE);
  const type = dv.getInt32(0, true);
  if (type < 0 || type > 9) return false;
  if (type === 0) return true;
  const sec = dv.getInt32(340, true);
  const usec = dv.getInt32(344, true);
  // 1990..2100, microseconds in range
  return sec > 631152000 && sec < 4102444800 && usec >= 0 && usec < 1_000_000;
}

export const utmpParser: ParserPlugin = {
  id: 'utmp',
  name: 'wtmp / btmp / utmp (binary)',
  detect(head, fileName) {
    const named = /(^|[/.])(w|b|u)tmp(x)?([.-]|$)/i.test(fileName);
    if (head.length < UTMP_SIZE) return 0;
    const n = Math.min(Math.floor(head.length / UTMP_SIZE), 32);
    let ok = 0;
    for (let k = 0; k < n; k++) if (plausible(head, k * UTMP_SIZE)) ok++;
    const score = ok / n;
    if (score < 0.9) return 0;
    return named ? 1 : 0.9;
  },
  parse(data, ctx, emit) {
    const isBtmp = /btmp/i.test(ctx.fileName);
    const count = Math.floor(data.length / UTMP_SIZE);
    let batch: LogRecord[] = [];
    for (let k = 0; k < count; k++) {
      const off = k * UTMP_SIZE;
      const dv = new DataView(data.buffer, data.byteOffset + off, UTMP_SIZE);
      const type = dv.getInt32(0, true);
      if (type === 0) continue;
      const pid = dv.getInt32(4, true);
      const line = cstr(data, off + 8, 32);
      const id = cstr(data, off + 40, 4);
      const user = cstr(data, off + 44, 32);
      const host = cstr(data, off + 76, 256);
      const sec = dv.getInt32(340, true);
      const usec = dv.getInt32(344, true);
      const ip = addr(dv, 348);
      const typeName = UT_TYPES[type] ?? String(type);

      let event: string;
      if (isBtmp) event = 'failed_login';
      else if (type === 2) event = 'boot';
      else if (type === 1) event = user === 'shutdown' ? 'shutdown' : 'runlevel';
      else if (type === 7) event = 'login';
      else if (type === 8) event = 'logout';
      else event = typeName.toLowerCase();

      const fields: LogRecord['fields'] = { event, ut_type: typeName, line, id };
      if (user) fields.user = user;
      if (host) fields.remote_host = host;
      if (ip) fields.src_ip = ip;
      if (type === 8 || type === 1) {
        fields.exit_termination = dv.getInt16(332, true);
        fields.exit_status = dv.getInt16(334, true);
      }

      const who = user || '-';
      const from = host || ip;
      const message =
        event === 'boot' ? `system boot (kernel ${host || '?'})`
        : event === 'shutdown' ? 'system shutdown'
        : event === 'failed_login' ? `failed login for ${who} on ${line}${from ? ` from ${from}` : ''}`
        : event === 'login' ? `${who} logged in on ${line}${from ? ` from ${from}` : ''}`
        : event === 'logout' ? `logout on ${line}${user ? ` (${user})` : ''}`
        : `${typeName} ${who} ${line}`;

      batch.push({
        i: k, file: ctx.fileId, ts: sec * 1000 + Math.floor(usec / 1000),
        host: undefined, app: isBtmp ? 'btmp' : /utmp/i.test(ctx.fileName) ? 'utmp' : 'wtmp',
        pid: pid || undefined, message,
        raw: `[${type}] [${String(pid).padStart(5)}] [${id.padEnd(4)}] [${user.padEnd(8)}] [${line.padEnd(12)}] [${host.padEnd(16)}] [${ip.padEnd(15)}] [${new Date(sec * 1000 + usec / 1000).toISOString()}]`,
        fields,
      });
      if (batch.length >= 5000) { emit(batch); batch = []; }
    }
    if (batch.length) emit(batch);
  },
};
