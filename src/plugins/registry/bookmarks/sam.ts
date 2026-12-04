import type { Row } from '../../../core/plugin';
import { utf16, utf16z } from '../../../core/bytes';
import { filetimeToString } from '../../../core/time';
import type { RegKey } from '../hive';
import { scanDeleted } from '../deleted';
import { lastWrite, notFound, row, table, type BookmarkCtx, type BookmarkDef } from './util';

const ACB_FLAGS: [number, string][] = [
  [0x0001, 'Disabled'],
  [0x0002, 'Home directory required'],
  [0x0004, 'Password not required'],
  [0x0008, 'Temporary duplicate account'],
  [0x0010, 'Normal user account'],
  [0x0020, 'MNS logon account'],
  [0x0040, 'Interdomain trust account'],
  [0x0080, 'Workstation trust account'],
  [0x0100, 'Server trust account'],
  [0x0200, 'Password does not expire'],
  [0x0400, 'Locked out'],
];

const NEVER = 0x7fffffffffffffffn;

function samTime(v: DataView, o: number): string {
  if (v.byteLength < o + 8) return '';
  const t = v.getBigUint64(o, true);
  if (t === 0n || t === NEVER) return 'Never';
  return filetimeToString(t);
}

/**
 * Whether a hash entry in the V value holds a hash (never the hash itself).
 * Entry = offset/length pair; the blob starts with PekID (2) and revision (2).
 * Revision 1 (RC4, before Windows 10 1607): 4-byte header + 16-byte hash.
 * Revision 2 (AES): 24-byte header (PekID, revision, data offset, salt) + encrypted hash.
 * A blob that is only its header means no hash is stored.
 */
export function hashPresent(v: Uint8Array, entry: number): string {
  if (v.length < entry + 8) return '';
  const dv = new DataView(v.buffer, v.byteOffset, v.byteLength);
  const off = dv.getUint32(entry, true) + 0xcc;
  const len = dv.getUint32(entry + 4, true);
  if (len === 0) return 'No';
  if (len < 4 || off + len > v.length) return '';
  const rev = dv.getUint16(off + 2, true);
  if (rev === 1) return len >= 0x14 ? 'Yes' : 'No';
  if (rev === 2) return len > 0x18 ? 'Yes' : 'No';
  return '';
}

/** Read a string entry from the user's V value (offset/length table, data from 0xCC). */
function vString(v: Uint8Array, entry: number): string {
  if (v.length < entry + 8) return '';
  const dv = new DataView(v.buffer, v.byteOffset, v.byteLength);
  const off = dv.getUint32(entry, true) + 0xcc;
  const len = dv.getUint32(entry + 4, true);
  if (len === 0 || off + len > v.length) return '';
  return utf16(v.subarray(off, off + len));
}

function userRow(ctx: BookmarkCtx, u: RegKey, nameByRid: Map<number, string>, created: Map<number, string>): Row {
  const rid = parseInt(u.name, 16);
  const f = u.value('F')?.data() || new Uint8Array(0);
  const v = u.value('V')?.data() || new Uint8Array(0);
  const fv = new DataView(f.buffer, f.byteOffset, f.byteLength);
  const flags = f.length >= 0x3a ? fv.getUint16(0x38, true) : 0;
  const hint = u.value('UserPasswordHint');
  return row(ctx, u, u.name, {
    rid: String(rid),
    user: vString(v, 0x0c) || nameByRid.get(rid) || '',
    fullName: vString(v, 0x18),
    comment: vString(v, 0x24),
    created: created.get(rid) || '',
    keyWrite: lastWrite(u),
    password: hashPresent(v, 0xa8),
    lastLogin: samTime(fv, 0x08),
    pwdLastSet: samTime(fv, 0x18),
    expires: samTime(fv, 0x20),
    lastFailed: samTime(fv, 0x28),
    logins: f.length >= 0x44 ? String(fv.getUint16(0x42, true)) : '',
    failed: f.length >= 0x42 ? String(fv.getUint16(0x40, true)) : '',
    flags: ACB_FLAGS.filter(([b]) => flags & b).map(([, n]) => n).join(', '),
    hint: hint ? utf16z(hint.data()) : '',
    state: '',
  }, 'F');
}

/** A binary SID (revision, count, 6-byte authority, sub-authorities) as S-1-...; returns the SID and its length. */
export function readSid(d: Uint8Array, o: number): { sid: string; len: number } | undefined {
  if (o + 8 > d.length) return undefined;
  const count = d[o + 1];
  const len = 8 + count * 4;
  if (d[o] !== 1 || count > 15 || o + len > d.length) return undefined;
  let auth = 0;
  for (let i = 2; i < 8; i++) auth = auth * 256 + d[o + i];
  const dv = new DataView(d.buffer, d.byteOffset, d.byteLength);
  const subs: number[] = [];
  for (let i = 0; i < count; i++) subs.push(dv.getUint32(o + 8 + i * 4, true));
  return { sid: `S-1-${auth}${subs.map((x) => `-${x}`).join('')}`, len };
}

/**
 * Alias (group) C value: 0x34-byte header of offset/length pairs, data after it.
 * 0x10 name, 0x1C comment, 0x28 members offset, 0x2C members length, 0x30 member count.
 */
export function parseAliasC(c: Uint8Array): { name: string; comment: string; members: string[] } | undefined {
  if (c.length < 0x34) return undefined;
  const dv = new DataView(c.buffer, c.byteOffset, c.byteLength);
  const u = (o: number) => dv.getUint32(o, true);
  const s = (o: number, l: number) => (0x34 + o + l <= c.length ? utf16(c.subarray(0x34 + o, 0x34 + o + l)) : '');
  const members: string[] = [];
  let p = 0x34 + u(0x28);
  const end = Math.min(c.length, p + u(0x2c));
  for (let i = 0; i < u(0x30) && p < end; i++) {
    const r = readSid(c, p);
    if (!r) break;
    members.push(r.sid);
    p += r.len;
  }
  return { name: s(u(0x10), u(0x14)), comment: s(u(0x1c), u(0x20)), members };
}

const groups: BookmarkDef = {
  id: 'sam.groups',
  section: 'Accounts',
  group: 'SAM',
  label: 'Group membership',
  description: 'Local groups (Builtin and Account aliases) and their members.',
  run(ctx) {
    const users = ctx.hive.get('SAM\\Domains\\Account\\Users\\Names');
    const nameByRid = new Map<number, string>();
    for (const n of users?.subkeys() || []) {
      const def = n.value('');
      if (def) nameByRid.set(def.type >>> 0, n.name);
    }
    // The computer's own SID: the last 24 bytes of the Account key's V value.
    const av = ctx.hive.get('SAM\\Domains\\Account')?.value('V')?.data();
    const machine = av && av.length >= 24 ? readSid(av, av.length - 24)?.sid : undefined;
    const rows: Row[] = [];
    let found = false;
    for (const [domain, path] of [['Builtin', 'SAM\\Domains\\Builtin\\Aliases'], ['Account', 'SAM\\Domains\\Account\\Aliases']]) {
      const k = ctx.hive.get(path);
      if (!k) continue;
      found = true;
      for (const a of k.subkeys()) {
        const c = a.value('C');
        if (!c) continue;
        const g = parseAliasC(c.data());
        if (!g) continue;
        const members = g.members.map((sid) => {
          const n = machine && sid.startsWith(`${machine}-`) ? nameByRid.get(parseInt(sid.slice(machine.length + 1), 10)) : undefined;
          return n ? `${n} (${sid})` : sid;
        });
        const r = row(ctx, a, `${a.offset}`, {
          domain,
          group: g.name,
          rid: String(parseInt(a.name, 16)),
          count: String(g.members.length),
          members: members.join(', '),
          comment: g.comment,
          lastWrite: lastWrite(a),
        }, 'C');
        if (g.name === 'Administrators' && g.members.length > 1) r.tone = 'warn';
        rows.push(r);
      }
    }
    if (!found) return notFound('Group membership', 'SAM\\Domains\\Builtin\\Aliases');
    return table(
      'Group membership',
      [
        { key: 'domain', label: 'Domain' }, { key: 'group', label: 'Group' }, { key: 'rid', label: 'RID' }, { key: 'count', label: 'Members' },
        { key: 'members', label: 'Member SIDs', mono: true }, { key: 'comment', label: 'Comment' }, { key: 'lastWrite', label: 'Group key last write (UTC)', mono: true },
      ],
      rows,
      [
        machine
          ? `Members are read from each group's C value. This computer's SID is ${machine}; its accounts are named from Users\\Names in this hive. Domain and well-known SIDs are shown as SIDs.`
          : 'Members are read from each group\'s C value. The computer SID could not be read, so members are shown as SIDs only.',
        'The group key last write is when the group last changed, for example when a member was added or removed.',
      ],
    );
  },
};

const users: BookmarkDef = {
  id: 'sam.users',
  section: 'Accounts',
  group: 'SAM',
  label: 'User accounts',
  description: 'Local accounts with RID, last login, password change and login counts.',
  run(ctx) {
    const path = 'SAM\\Domains\\Account\\Users';
    const k = ctx.hive.get(path);
    if (!k) return notFound('User accounts', path);
    const names = k.subkey('Names');
    // RID -> account creation hint (Names\<user> last write)
    const created = new Map<number, string>();
    const nameByRid = new Map<number, string>();
    for (const n of names?.subkeys() || []) {
      const def = n.value('');
      if (def) {
        created.set(def.type >>> 0, lastWrite(n));
        nameByRid.set(def.type >>> 0, n.name);
      }
    }
    const rows: Row[] = [];
    const live = new Set<number>();
    for (const u of k.subkeys()) {
      if (!/^[0-9A-F]{8}$/i.test(u.name)) continue;
      live.add(parseInt(u.name, 16));
      rows.push(userRow(ctx, u, nameByRid, created));
    }
    // Deleted user keys recovered from unallocated space (RIDs with no live key).
    const scan = scanDeleted(ctx.hive);
    const delNames = new Map<number, string>();
    for (const d of scan.keys) {
      const def = d.value('');
      if (def && d.parentOffset === names?.offset) delNames.set(def.type >>> 0, d.name);
    }
    let deletedCount = 0;
    for (const d of scan.keys) {
      if (!/^[0-9A-F]{8}$/i.test(d.name) || !d.value('F') || !d.value('V')) continue;
      const rid = parseInt(d.name, 16);
      if (live.has(rid)) continue;
      const r = userRow(ctx, d, new Map([...delNames, ...nameByRid]), created);
      r.cells.state = 'Deleted (recovered)';
      r.tone = 'deleted';
      rows.push(r);
      deletedCount++;
    }
    return table(
      'User accounts',
      [
        { key: 'rid', label: 'RID' },
        { key: 'user', label: 'User name' },
        { key: 'fullName', label: 'Full name' },
        { key: 'comment', label: 'Comment' },
        { key: 'created', label: 'Created or last renamed (UTC)', mono: true },
        { key: 'keyWrite', label: 'User key last write (UTC)', mono: true },
        { key: 'password', label: 'Password set' },
        { key: 'lastLogin', label: 'Last login (UTC)', mono: true },
        { key: 'pwdLastSet', label: 'Password last set (UTC)', mono: true },
        { key: 'expires', label: 'Account expires', mono: true },
        { key: 'lastFailed', label: 'Last failed login (UTC)', mono: true },
        { key: 'logins', label: 'Login count' },
        { key: 'failed', label: 'Failed count' },
        { key: 'flags', label: 'Account flags' },
        { key: 'hint', label: 'Password hint' },
        { key: 'state', label: 'State' },
      ],
      rows,
      [
        'Times come from the F value; names and comments from the V value.',
        '"Created or last renamed" is the last-write time of the Names\\<user> key. That key is named after the account, so renaming the account gives it a new key and this time becomes the rename time. A rename also updates the user key last write (Windows Registry Forensics, ch. 3); compare it with the ProfileList key in SOFTWARE.',
        '"Password set" says only whether an NT password hash is stored (Yes / No); the hash itself is never read out.',
        '"Password not required" means password length and complexity policy does not apply to the account. It does not mean the account has no password.',
        'Password hashes are not extracted.',
        'Password hint is the UserPasswordHint value, typed by the user. People sometimes type the password itself here (Ch. 3).',
        deletedCount
          ? `${deletedCount} deleted user key(s) were recovered from unallocated space and are marked "Deleted (recovered)". Their values may be partly overwritten; check them in Deleted entries.`
          : 'No deleted user keys were recovered from unallocated space.',
      ],
      path,
    );
  },
};

export const SAM_BOOKMARKS: BookmarkDef[] = [users, groups];
