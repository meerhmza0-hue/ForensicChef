import type { Row } from '../../../core/plugin';
import { utf16 } from '../../../core/bytes';
import { filetimeToString } from '../../../core/time';
import { lastWrite, notFound, row, table, type BookmarkDef } from './util';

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
    for (const u of k.subkeys()) {
      if (!/^[0-9A-F]{8}$/i.test(u.name)) continue;
      const rid = parseInt(u.name, 16);
      const f = u.value('F')?.data() || new Uint8Array(0);
      const v = u.value('V')?.data() || new Uint8Array(0);
      const fv = new DataView(f.buffer, f.byteOffset, f.byteLength);
      const flags = f.length >= 0x3a ? fv.getUint16(0x38, true) : 0;
      rows.push(
        row(ctx, u, u.name, {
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
        }, 'F'),
      );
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
      ],
      rows,
      [
        'Times come from the F value; names and comments from the V value.',
        '"Created or last renamed" is the last-write time of the Names\\<user> key. That key is named after the account, so renaming the account gives it a new key and this time becomes the rename time. A rename also updates the user key last write (Windows Registry Forensics, ch. 3); compare it with the ProfileList key in SOFTWARE.',
        '"Password set" says only whether an NT password hash is stored (Yes / No); the hash itself is never read out.',
        '"Password not required" means password length and complexity policy does not apply to the account. It does not mean the account has no password.',
        'Password hashes are not extracted.',
      ],
      path,
    );
  },
};

export const SAM_BOOKMARKS: BookmarkDef[] = [users];
