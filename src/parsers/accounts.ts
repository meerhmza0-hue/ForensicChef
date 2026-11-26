import type { LogRecord, ParserPlugin } from '../core/types';
import { headText, lines, textRatio } from '../core/text';

/**
 * Account databases: /etc/passwd, /etc/shadow, /etc/group (and their "-" backups).
 * One record per entry, flagged for common persistence / misconfiguration findings:
 * extra UID 0 accounts, system accounts with login shells, empty or weak password hashes,
 * unexpected members of admin groups. shadow's "last changed" day becomes the timestamp.
 */
type Kind = 'passwd' | 'shadow' | 'group';

const RE: Record<Kind, RegExp> = {
  passwd: /^[^:\s]+:[^:]*:\d+:\d+:[^:]*:[^:]*:[^:]*$/,
  shadow: /^[^:\s]+:[^:]*:\d*:\d*:\d*:\d*:\d*:\d*:[^:]*$/,
  group: /^[^:\s]+:[^:]*:\d+:[^:]*$/,
};
const NAME: Record<Kind, RegExp> = { passwd: /(^|[/.])passwd-?$/i, shadow: /(^|[/.])shadow-?$/i, group: /(^|[/.])group-?$/i };

const ADMIN_GROUPS = new Set(['root', 'sudo', 'wheel', 'admin', 'adm', 'docker', 'lxd', 'disk', 'shadow']);
const NOLOGIN = /(nologin|false|sync|shutdown|halt)$/;

function kindOf(sample: string[], fileName: string): [Kind, number] | undefined {
  const lines = sample.filter((l) => !l.startsWith('#') && !/^[+-]/.test(l));
  if (!lines.length) return undefined;
  let best: [Kind, number] | undefined;
  for (const k of ['passwd', 'shadow', 'group'] as Kind[]) {
    let r = lines.filter((l) => RE[k].test(l)).length / lines.length;
    if (NAME[k].test(fileName)) r += 0.2;
    if (!best || r > best[1]) best = [k, r];
  }
  return best && best[1] >= 0.9 ? best : undefined;
}

/** Name the hashing scheme without ever copying the hash itself into a field. */
export function hashKind(h: string): string {
  if (h === '') return 'empty';
  if (/^[!*]/.test(h)) return h.length <= 2 ? 'locked' : 'locked_hash';
  const m = /^\$([^$]+)\$/.exec(h);
  if (m) return ({ '1': 'md5', '2a': 'bcrypt', '2b': 'bcrypt', '2y': 'bcrypt', '5': 'sha256', '6': 'sha512', y: 'yescrypt', gy: 'gost-yescrypt', '7': 'scrypt' } as Record<string, string>)[m[1]] ?? 'other';
  return h.length === 13 ? 'des' : 'other';
}

const WEAK = new Set(['empty', 'md5', 'des']);

export const accountsParser: ParserPlugin = {
  id: 'accounts',
  name: 'passwd / shadow / group',
  detect(head, fileName) {
    if (textRatio(head) < 0.95) return 0;
    const k = kindOf(headText(head).slice(0, 300), fileName);
    return k ? Math.min(1, k[1]) : 0;
  },
  parse(data, ctx, emit) {
    const kind = kindOf(headText(data, 65536).slice(0, 300), ctx.fileName)?.[0] ?? 'passwd';
    let batch: LogRecord[] = [];
    let i = 0;
    for (const line of lines(data)) {
      if (!line.trim()) continue;
      const p = line.split(':');
      const user = p[0];
      const fields: LogRecord['fields'] = {};
      let ts: number | undefined;
      let message = line;
      let level: string | undefined;
      if (line.startsWith('#') || !RE[kind].test(line)) {
        fields.unparsed = 1;
      } else if (kind === 'passwd') {
        const [, pw, uid, gid, gecos, home, shell] = p;
        Object.assign(fields, { user, uid: +uid, gid: +gid, home, shell });
        if (gecos) fields.gecos = gecos;
        const canLogin = !NOLOGIN.test(shell) && shell !== '';
        fields.login_shell = canLogin ? 1 : 0;
        if (+uid === 0 && user !== 'root') { fields.event = 'uid0_account'; level = 'crit'; }
        else if (pw !== 'x' && pw !== '*' && pw !== '!') { fields.event = 'passwd_hash_inline'; fields.hash = hashKind(pw); level = 'warning'; }
        else if (canLogin && +uid > 0 && +uid < 1000) { fields.event = 'system_account_shell'; level = 'warning'; }
        message = `${user} uid=${uid} gid=${gid} ${home} ${shell}${gecos ? ` (${gecos})` : ''}`;
      } else if (kind === 'shadow') {
        const [, hash, last, min, max, warn, inactive, expire] = p;
        fields.user = user;
        fields.hash = hashKind(hash);
        if (last) { fields.last_change_day = +last; if (+last > 0) ts = +last * 86400_000; }
        if (min) fields.min_days = +min;
        if (max) fields.max_days = +max;
        if (warn) fields.warn_days = +warn;
        if (inactive) fields.inactive_days = +inactive;
        if (expire) fields.expire_day = +expire;
        if (fields.hash === 'empty') { fields.event = 'empty_password'; level = 'crit'; }
        else if (WEAK.has(String(fields.hash))) { fields.event = 'weak_password_hash'; level = 'warning'; }
        else if (!String(fields.hash).startsWith('locked')) fields.event = 'password_set';
        // Never echo the hash itself into the UI message; it stays only in `raw`.
        message = `${user} hash=${fields.hash}${last ? ` changed=${new Date(+last * 86400_000).toISOString().slice(0, 10)}` : ''}`;
      } else {
        const [, , gid, members] = p;
        const list = members ? members.split(',').filter(Boolean) : [];
        Object.assign(fields, { group: user, gid: +gid, members: list.join(',') });
        if (ADMIN_GROUPS.has(user) && list.length) { fields.event = 'privileged_group'; level = 'notice'; }
        if (+gid === 0 && user !== 'root') { fields.event = 'gid0_group'; level = 'warning'; }
        message = `${user} gid=${gid}${list.length ? ` members: ${list.join(', ')}` : ''}`;
      }
      batch.push({ i: i++, file: ctx.fileId, ts, app: kind, level, message, raw: line, fields });
      if (batch.length >= 5000) { emit(batch); batch = []; }
    }
    if (batch.length) emit(batch);
  },
};
