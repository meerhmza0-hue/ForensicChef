import type { LogRecord, ParserPlugin } from '../core/types';
import { headText, lines, textRatio } from '../core/text';
import { classifyCommand } from './commands';

/**
 * Linux audit log (/var/log/audit/audit.log), RAW or ENRICHED format:
 *   [node=host ]type=SYSCALL msg=audit(1709287200.123:456): arch=c000003e syscall=59 ... key="exec"
 * USER_* records nest a second msg='op=... acct="x" ... res=success'. ENRICHED logs append
 * "\x1d" followed by resolved UPPERCASE names (AUID="alice" UID="root").
 * One record per line; records belonging to the same event share `serial`.
 */
const RE_HEAD = /^(?:node=(\S+) )?type=(\S+) msg=audit\((\d+)\.(\d+):(\d+)\):\s?(.*)$/;
const RE_KV = /([A-Za-z_][\w-]*)=("[^"]*"|'[^']*'|\S+)/g;

const hexOk = (v: string) => v.length >= 2 && v.length % 2 === 0 && /^[0-9A-F]+$/.test(v);
const dec = new TextDecoder('utf-8', { fatal: false });

/** Audit hex-encodes values that contain spaces, quotes or control chars. NULs separate argv. */
export function unhex(v: string): string {
  const b = new Uint8Array(v.length / 2);
  for (let i = 0; i < b.length; i++) b[i] = parseInt(v.substr(i * 2, 2), 16);
  return dec.decode(b).replace(/\0+$/, '').replace(/\0/g, ' ');
}

// Keys whose unquoted value may be hex-encoded text (a0.. only inside EXECVE).
const HEXY = new Set(['proctitle', 'cmd', 'comm', 'exe', 'name', 'cwd', 'data', 'acct', 'path', 'old', 'new']);

function kv(s: string, type: string, into: Record<string, string>) {
  // matchAll keeps its own cursor, so the recursive call for nested msg='…' can't reset ours.
  for (const m of s.matchAll(RE_KV)) {
    const k = m[1];
    let v = m[2];
    if (k === 'msg' && v.startsWith("'")) { kv(v.slice(1, -1), type, into); continue; }
    if (v[0] === '"' || v[0] === "'") v = v.slice(1, -1);
    else if ((HEXY.has(k) || (type === 'EXECVE' && /^a\d+$/.test(k))) && hexOk(v)) v = unhex(v);
    into[k] = v;
  }
}

const present = (v: string | undefined) => v !== undefined && v !== '?' && v !== '' && v !== '(none)';
const UNSET = '4294967295';

/** Map an audit record type to the app-wide event vocabulary (reused so existing views pick them up). */
function eventFor(type: string, f: Record<string, string>): string | undefined {
  const ok = f.res === 'success' || f.res === 'yes' || f.res === '1';
  switch (type) {
    case 'USER_AUTH': return ok ? undefined : 'auth_failure';
    case 'USER_LOGIN': return ok ? 'audit_login' : 'audit_login_failed';
    case 'USER_START': return 'session_opened';
    case 'USER_END': return 'session_closed';
    case 'USER_CMD': return 'sudo_command';
    case 'ADD_USER': return 'user_created';
    case 'DEL_USER': return 'user_deleted';
    case 'ADD_GROUP': return 'group_created';
    case 'DEL_GROUP': return 'group_deleted';
    case 'USER_CHAUTHTOK': case 'USER_MGMT': case 'GRP_MGMT': case 'ACCT_LOCK': case 'ACCT_UNLOCK':
      return /password|chauthtok/i.test(f.op ?? type) ? 'password_changed' : 'account_modified';
    case 'USER_ROLE_CHANGE': case 'ROLE_ASSIGN': return 'role_changed';
    case 'EXECVE': return 'exec';
    case 'AVC': case 'USER_AVC': case 'SELINUX_ERR': return /denied/.test(f.seresult ?? '') || /denied/.test(f.msg ?? '') || type === 'SELINUX_ERR' ? 'selinux_denied' : undefined;
    case 'CONFIG_CHANGE': return 'audit_config_change';
    case 'DAEMON_START': case 'DAEMON_END': case 'DAEMON_ABORT': return 'auditd_' + type.slice(7).toLowerCase();
    case 'SERVICE_START': return 'service_start';
    case 'SERVICE_STOP': return 'service_stop';
    case 'SYSTEM_BOOT': return 'boot';
    case 'SYSTEM_SHUTDOWN': return 'shutdown';
    case 'KERN_MODULE': return 'kernel_module';
    case 'SYSCALL': return present(f.key) ? 'audit_rule_hit' : undefined;
  }
  if (type.startsWith('ANOM_')) return 'audit_anomaly';
  return undefined;
}

/** Parse one audit.log line. Exported for audit events delivered through the systemd journal. */
export function auditRecord(line: string, i: number, fileId: number): LogRecord {
  return toRecord(line, i, fileId);
}

function toRecord(line: string, i: number, fileId: number): LogRecord {
  const m = RE_HEAD.exec(line);
  if (!m) return { i, file: fileId, message: line, raw: line, fields: { unparsed: 1 } };
  const [, node, type, sec, ms, serial, rest] = m;
  // ENRICHED format: interpreted values after a GS (0x1d) separator.
  const gs = rest.indexOf('\x1d');
  const body = gs >= 0 ? rest.slice(0, gs) : rest;
  const f: Record<string, string> = {};
  kv(body, type, f);
  const enr: Record<string, string> = {};
  if (gs >= 0) kv(rest.slice(gs + 1), type, enr);

  const fields: LogRecord['fields'] = { audit_type: type, serial: +serial };
  for (const [k, v] of Object.entries(f)) if (present(v)) fields[k] = /^-?\d+$/.test(v) && v.length < 16 ? +v : v;
  for (const [k, v] of Object.entries(enr)) if (present(v)) fields[k] = v;

  // Normalise to the app-wide field names.
  const user = [f.acct, f.auid !== UNSET ? enr.AUID : undefined, enr.UID].find(present);
  if (user) fields.user = user;
  // No name recorded (RAW format): fall back to the login UID so the actor is never blank.
  else if (present(f.auid) && f.auid !== UNSET && (type.startsWith('USER_') || type === 'EXECVE' || type === 'SYSCALL')) fields.user = `auid=${f.auid}`;
  // In audit records `uid` is the acting process; for account-management events the
  // account being changed is `id`. Expose that as `uid` (app-wide meaning) and keep the actor.
  if (/^(ADD|DEL)_(USER|GROUP)$|^(USER|GRP)_MGMT$|^USER_CHAUTHTOK$|^ACCT_/.test(type) && present(f.id) && /^\d+$/.test(f.id)) {
    if (f.uid !== undefined) fields.actor_uid = +f.uid;
    fields.uid = +f.id;
  }
  if (present(f.addr)) fields.src_ip = f.addr;
  if (present(f.hostname) && f.hostname !== f.addr) fields.remote_host = f.hostname;

  let message = rest.replace(/\x1d.*$/, '');
  const who = String(fields.user ?? '?');
  if (type === 'EXECVE') {
    const argc = +(f.argc ?? 0);
    const argv: string[] = [];
    for (let k = 0; k < Math.max(argc, 64) && f['a' + k] !== undefined; k++) argv.push(f['a' + k]);
    fields.command = argv.join(' ');
    message = `exec: ${fields.command}`;
  } else if (type === 'PROCTITLE' && f.proctitle) {
    fields.command = f.proctitle;
    message = `proctitle: ${f.proctitle}`;
  } else if (type === 'USER_CMD' && f.cmd) {
    fields.command = f.cmd;
    if (present(f.cwd)) fields.cwd = f.cwd;
    message = `${who} ran ${f.cmd}${present(f.terminal) ? ` on ${f.terminal}` : ''} (${f.res ?? '?'})`;
  } else if ((type === 'SERVICE_START' || type === 'SERVICE_STOP') && f.unit) {
    message = `service ${type === 'SERVICE_START' ? 'start' : 'stop'} ${f.unit}`;
  } else if (type.startsWith('USER_') || type.startsWith('CRED_') || type === 'ADD_USER' || type === 'DEL_USER') {
    message = `${f.op ?? type.toLowerCase()} ${who}${present(f.addr) ? ` from ${f.addr}` : ''}${present(f.exe) ? ` via ${f.exe}` : ''} → ${f.res ?? '?'}`;
  }

  const event = eventFor(type, f);
  if (event) fields.event = event;
  if (typeof fields.command === 'string') {
    const t = classifyCommand(fields.command);
    if (t) fields.technique = t.id;
  }

  const ok = f.res ?? (f.success === 'yes' ? 'success' : f.success === 'no' ? 'failed' : undefined);
  return {
    i, file: fileId, ts: +sec * 1000 + +ms.slice(0, 3).padEnd(3, '0'),
    host: node, app: 'audit:' + type, pid: f.pid ? +f.pid : undefined,
    level: ok === 'failed' || ok === 'no' || event === 'audit_anomaly' || event === 'selinux_denied' ? 'warning' : 'info',
    message, raw: line, fields,
  };
}

export const auditdParser: ParserPlugin = {
  id: 'auditd',
  name: 'Linux audit log (auditd)',
  detect(head, fileName) {
    if (textRatio(head) < 0.9) return 0;
    const sample = headText(head).slice(0, 200);
    if (!sample.length) return 0;
    const hits = sample.filter((l) => RE_HEAD.test(l)).length / sample.length;
    if (hits < 0.5) return 0;
    return Math.min(1, hits + (/audit/i.test(fileName) ? 0.1 : 0.05));
  },
  parse(data, ctx, emit) {
    let batch: LogRecord[] = [];
    let i = 0;
    for (const line of lines(data)) {
      if (!line) continue;
      batch.push(toRecord(line, i++, ctx.fileId));
      if (batch.length >= 5000) { emit(batch); batch = []; }
    }
    if (batch.length) emit(batch);
  },
};
