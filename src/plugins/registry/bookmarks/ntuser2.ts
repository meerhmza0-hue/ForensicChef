/** NTUSER.DAT bookmarks added from the Kroll batch review (Tier A). */
import type { Row } from '../../../core/plugin';
import { utf16z } from '../../../core/bytes';
import { filetimeFromBytes, filetimeToString } from '../../../core/time';
import type { RegKey } from '../hive';
import { decodeValue } from '../values';
import { pidlPath } from './shellitems';
import { CONSENT_COLUMNS, CONSENT_NOTE, STARTUP_COLUMNS, consentRows, startupApprovedRows } from './software2';
import {
  col, lastWrite, mruList, mruListEx, notFound, num, qwordTime, row, str, table, u32, utf16Strings,
  type BookmarkCtx, type BookmarkDef,
} from './util';

const NU = 'NTUSER';
const CV = 'Software\\Microsoft\\Windows\\CurrentVersion';
const EXPLORER = `${CV}\\Explorer`;

/** Values of an MRU key in MRUListEx order (falls back to numeric value names). */
function mruValues(k: RegKey) {
  const order = mruListEx(k);
  if (order.length) return order.map((n) => k.value(String(n))).filter((v) => !!v).map((v) => v!);
  return k.values().filter((v) => /^\d+$/.test(v.name)).sort((a, b) => Number(a.name) - Number(b.name));
}

const runMru: BookmarkDef = {
  id: 'ntuser.runmru',
  group: NU,
  section: 'Execution',
  label: 'RunMRU',
  description: 'Commands typed into the Run dialog (Win+R), newest first.',
  run(ctx) {
    const path = `${EXPLORER}\\RunMRU`;
    const k = ctx.hive.get(path);
    if (!k) return notFound('RunMRU', path);
    const order = mruList(k);
    const names = order.length ? order : k.values().map((v) => v.name).filter((n) => /^[a-z]$/i.test(n)).sort();
    const rows = names.filter((n) => k.value(n)).map((n, i) =>
      row(ctx, k, n, { order: String(i), value: n, command: str(k, n).replace(/\\1$/, ''), lastWrite: i === 0 ? lastWrite(k) : '' }, n));
    return table('RunMRU', [col('order', 'MRU order'), col('value', 'Value'), col('command', 'Command', true), col('lastWrite', 'Key last write (UTC)', true)], rows, ['Order comes from MRUList (0 = most recent). The key last-write time is when the order-0 command was run. The trailing "\\1" Windows adds is removed.'], path);
  },
};

const typedUrls: BookmarkDef = {
  id: 'ntuser.typedurls',
  group: NU,
  section: 'Internet',
  label: 'TypedURLs',
  description: 'Addresses typed into Internet Explorer / File Explorer, with the time each was typed.',
  run(ctx) {
    const path = 'Software\\Microsoft\\Internet Explorer\\TypedURLs';
    const k = ctx.hive.get(path);
    if (!k) return notFound('TypedURLs', path);
    const times = ctx.hive.get('Software\\Microsoft\\Internet Explorer\\TypedURLsTime');
    const vals = k.values().filter((v) => /^url\d+$/i.test(v.name)).sort((a, b) => Number(a.name.slice(3)) - Number(b.name.slice(3)));
    const rows = vals.map((v) => {
      const t = times?.value(v.name)?.data();
      return row(ctx, k, v.name, {
        value: v.name,
        url: str(k, v.name),
        typed: t && t.length >= 8 ? filetimeToString(filetimeFromBytes(t)) : '',
        lastWrite: v.name.toLowerCase() === 'url1' ? lastWrite(k) : '',
      }, v.name);
    });
    return table(
      'TypedURLs',
      [col('value', 'Value'), col('url', 'URL / path', true), col('typed', 'Typed (UTC)', true), col('lastWrite', 'Key last write (UTC)', true)],
      rows,
      [
        'url1 is the most recent. "Typed" comes from TypedURLsTime (Windows 8 and later).',
        'The key last write is shown on url1 only: when nothing else changed the key, it is when url1 was typed (Windows Registry Forensics, ch. 4). Some malware also writes to this key.',
      ],
      path,
    );
  },
};

// ---------- ComDlg32 ----------

function exeAndPidl(d: Uint8Array): { exe: string; path: string } {
  const exe = utf16z(d);
  const start = (exe.length + 1) * 2;
  return { exe, path: start < d.length ? pidlPath(d, start) : '' };
}

const comDlg: BookmarkDef = {
  id: 'ntuser.comdlg32',
  group: NU,
  section: 'Files and folders',
  label: 'Open / Save dialog history',
  description: 'Files opened or saved through Windows file dialogs (OpenSavePidlMRU) and the programs and folders used (LastVisitedPidlMRU).',
  run(ctx) {
    const base = `${EXPLORER}\\ComDlg32`;
    const k = ctx.hive.get(base);
    if (!k) return notFound('Open / Save dialog history', base);
    const rows: Row[] = [];
    const osp = k.subkey('OpenSavePidlMRU') || k.subkey('OpenSaveMRU');
    for (const ext of osp?.subkeys() || []) {
      mruValues(ext).forEach((v, i) => {
        const isPidl = osp!.name === 'OpenSavePidlMRU';
        rows.push(row(ctx, ext, `${ext.offset}:${v.name}`, {
          list: 'Opened / saved',
          ext: ext.name,
          order: String(i),
          program: '',
          path: isPidl ? pidlPath(v.data()) : str(ext, v.name),
          lastWrite: i === 0 ? lastWrite(ext) : '',
        }, v.name));
      });
    }
    for (const [name, label] of [['LastVisitedPidlMRU', 'Last folder per program'], ['LastVisitedPidlMRULegacy', 'Last folder per program (legacy)'], ['FirstFolder', 'First folder per program']] as const) {
      const lk = k.subkey(name);
      if (!lk) continue;
      mruValues(lk).forEach((v, i) => {
        const r = exeAndPidl(v.data());
        rows.push(row(ctx, lk, `${lk.offset}:${v.name}`, { list: label, ext: '', order: String(i), program: r.exe, path: r.path, lastWrite: i === 0 ? lastWrite(lk) : '' }, v.name));
      });
    }
    const cid = k.subkey('CIDSizeMRU');
    if (cid) {
      mruValues(cid).forEach((v, i) => {
        rows.push(row(ctx, cid, `${cid.offset}:${v.name}`, { list: 'Programs that used a dialog', ext: '', order: String(i), program: utf16z(v.data()), path: '', lastWrite: i === 0 ? lastWrite(cid) : '' }, v.name));
      });
    }
    const lv = k.subkey('LastVisitedMRU');
    if (lv) {
      const order = mruList(lv);
      order.forEach((n, i) => {
        const v = lv.value(n);
        if (!v) return;
        const parts = decodeValue(v.type, v.data()).full.split('\u0000');
        rows.push(row(ctx, lv, `${lv.offset}:${n}`, { list: 'Last folder per program (XP)', ext: '', order: String(i), program: parts[0] || '', path: parts[1] || '', lastWrite: i === 0 ? lastWrite(lv) : '' }, n));
      });
    }
    return table(
      'Open / Save dialog history',
      [col('list', 'List'), col('ext', 'Extension'), col('order', 'MRU order'), col('program', 'Program'), col('path', 'Path', true), col('lastWrite', 'Key last write (UTC)', true)],
      rows,
      [
        'Paths are rebuilt from shell items (PIDLs). Items the decoder does not know are shown as [shell item 0xNN]; the raw bytes are in the hex pane.',
        'MRU order 0 is the most recent in each list; the key last-write time applies to that entry only.',
      ],
      base,
    );
  },
};

const recentApps: BookmarkDef = {
  id: 'ntuser.recentapps',
  group: NU,
  section: 'Execution',
  label: 'RecentApps',
  description: 'Apps launched with launch counts and last access, plus the files each opened (Windows 10 early builds).',
  run(ctx) {
    const path = `${CV}\\Search\\RecentApps`;
    const k = ctx.hive.get(path);
    if (!k) return notFound('RecentApps', path);
    const rows: Row[] = [];
    for (const a of k.subkeys()) {
      const app = str(a, 'AppId') || str(a, 'AppPath');
      rows.push(row(ctx, a, `${a.offset}`, { app, item: '', count: a.value('LaunchCount') ? String(num(a, 'LaunchCount')) : '', last: qwordTime(a, 'LastAccessedTime') }, 'LastAccessedTime'));
      for (const it of a.subkey('RecentItems')?.subkeys() || []) {
        rows.push(row(ctx, it, `${it.offset}`, { app, item: str(it, 'Path') || str(it, 'DisplayName'), count: '', last: qwordTime(it, 'LastAccessedTime') }, 'LastAccessedTime'));
      }
    }
    rows.sort((a, b) => b.cells.last.localeCompare(a.cells.last));
    return table('RecentApps', [col('app', 'App', true), col('item', 'Recent file', true), col('count', 'Launch count'), col('last', 'Last accessed (UTC)', true)], rows, ['Rows with a file are recent items of that app.'], path);
  },
};

const featureUsage: BookmarkDef = {
  id: 'ntuser.featureusage',
  group: NU,
  section: 'Execution',
  label: 'FeatureUsage (taskbar)',
  description: 'How often each app was launched from, switched to, or had its jump list opened on the taskbar.',
  run(ctx) {
    const path = `${EXPLORER}\\FeatureUsage`;
    const k = ctx.hive.get(path);
    if (!k) return notFound('FeatureUsage', path);
    const rows: Row[] = [];
    const labels: Record<string, string> = { AppLaunch: 'Launched from taskbar', AppSwitched: 'Switched to', ShowJumpView: 'Jump list opened', AppBadgeUpdated: 'Badge updated', TrayButtonClicked: 'Tray button clicked' };
    for (const sub of k.subkeys()) {
      for (const v of sub.values()) {
        rows.push(row(ctx, sub, `${sub.offset}:${v.name}`, { kind: labels[sub.name] || sub.name, app: v.name, count: String(num(sub, v.name) ?? ''), lastWrite: lastWrite(sub) }, v.name));
      }
    }
    rows.sort((a, b) => a.cells.kind.localeCompare(b.cells.kind) || Number(b.cells.count) - Number(a.cells.count));
    return table('FeatureUsage', [col('kind', 'Counter'), col('app', 'App', true), col('count', 'Count'), col('lastWrite', 'Key last write (UTC)', true)], rows, ['Counts are totals since the counter was created; there is no time per app.'], path);
  },
};

const mountPoints: BookmarkDef = {
  id: 'ntuser.mountpoints2',
  group: NU,
  section: 'Devices',
  label: 'MountPoints2',
  description: 'Volumes and network shares this user opened, with the last time each key changed.',
  run(ctx) {
    const path = `${EXPLORER}\\MountPoints2`;
    const k = ctx.hive.get(path);
    if (!k) return notFound('MountPoints2', path);
    const rows: Row[] = k.subkeys().map((m) => {
      let kind = 'Other';
      let decoded = m.name;
      if (/^\{[0-9a-f-]{36}\}$/i.test(m.name)) kind = 'Volume GUID';
      else if (m.name.startsWith('##')) {
        kind = 'Network share';
        decoded = m.name.replace(/#/g, '\\');
      } else if (/^[A-Z]$/i.test(m.name)) kind = 'Drive letter';
      const label = str(m, '_LabelFromReg') || str(m, '_LabelFromDesktopINI');
      return row(ctx, m, `${m.offset}`, { kind, name: decoded, label, lastWrite: lastWrite(m) });
    });
    rows.sort((a, b) => b.cells.lastWrite.localeCompare(a.cells.lastWrite));
    return table('MountPoints2', [col('kind', 'Kind'), col('name', 'Mount point', true), col('label', 'Label'), col('lastWrite', 'Key last write (UTC)', true)], rows, ['Match volume GUIDs with MountedDevices in SYSTEM to find the device. The last-write time is usually the last time the user opened it.'], path);
  },
};

const mappedDrives: BookmarkDef = {
  id: 'ntuser.mappeddrives',
  group: NU,
  section: 'Network',
  label: 'Mapped network drives',
  description: 'Persistent mapped drives (Network) and the Map Network Drive history.',
  run(ctx) {
    const rows: Row[] = [];
    for (const d of ctx.hive.get('Network')?.subkeys() || []) {
      rows.push(row(ctx, d, `${d.offset}`, { source: 'Mapped drive', drive: `${d.name}:`, remote: str(d, 'RemotePath'), user: str(d, 'UserName'), provider: str(d, 'ProviderName'), lastWrite: lastWrite(d) }, 'RemotePath'));
    }
    const mru = ctx.hive.get(`${EXPLORER}\\Map Network Drive MRU`);
    if (mru) {
      mruList(mru).forEach((n, i) => {
        if (mru.value(n)) rows.push(row(ctx, mru, `mru:${n}`, { source: `Map Network Drive MRU #${i}`, drive: '', remote: str(mru, n), user: '', provider: '', lastWrite: i === 0 ? lastWrite(mru) : '' }, n));
      });
    }
    if (!rows.length) return notFound('Mapped network drives', 'Network');
    return table('Mapped network drives', [col('source', 'Source'), col('drive', 'Drive'), col('remote', 'Remote path', true), col('user', 'User name'), col('provider', 'Provider'), col('lastWrite', 'Key last write (UTC)', true)], rows);
  },
};

const rdp: BookmarkDef = {
  id: 'ntuser.rdp',
  group: NU,
  section: 'Network',
  label: 'Remote Desktop history',
  description: 'Computers this user connected to with Remote Desktop, with the user name hint.',
  run(ctx) {
    const base = 'Software\\Microsoft\\Terminal Server Client';
    const rows: Row[] = [];
    const def = ctx.hive.get(`${base}\\Default`);
    for (const v of (def?.values() || []).filter((x) => /^MRU\d+$/i.test(x.name)).sort((a, b) => Number(a.name.slice(3)) - Number(b.name.slice(3)))) {
      rows.push(row(ctx, def!, v.name, { source: v.name, server: str(def, v.name), user: '', lastWrite: v.name.toUpperCase() === 'MRU0' ? lastWrite(def) : '' }, v.name));
    }
    for (const s of ctx.hive.get(`${base}\\Servers`)?.subkeys() || []) {
      rows.push(row(ctx, s, `${s.offset}`, { source: 'Servers', server: s.name, user: str(s, 'UsernameHint'), lastWrite: lastWrite(s) }, 'UsernameHint'));
    }
    if (!rows.length) return notFound('Remote Desktop history', `${base}\\Default`);
    return table('Remote Desktop history', [col('source', 'Source'), col('server', 'Computer', true), col('user', 'User name hint'), col('lastWrite', 'Key last write (UTC)', true)], rows, ['MRU0 is the most recent. A Servers key\'s last-write time is usually the last connection to it.']);
  },
};

// ---------- Office ----------

function officeKeys(ctx: BookmarkCtx): { ver: string; key: RegKey }[] {
  const office = ctx.hive.get('Software\\Microsoft\\Office');
  return (office?.subkeys() || []).filter((k) => /^\d+\.\d+$/.test(k.name)).map((k) => ({ ver: k.name, key: k }));
}

const OFFICE_VERSIONS: Record<string, string> = { '11.0': '2003', '12.0': '2007', '14.0': '2010', '15.0': '2013', '16.0': '2016 / 2019 / 365' };

/** "[F00000000][T01D9A1B2C3D4E5F6][O00000000]*C:\path" */
export function parseOfficeMru(s: string): { time: string; path: string } {
  const star = s.indexOf('*');
  const t = /\[T([0-9A-F]{16})\]/i.exec(s);
  return { time: t ? filetimeToString(BigInt('0x' + t[1])) : '', path: star >= 0 ? s.slice(star + 1) : s };
}

const officeMru: BookmarkDef = {
  id: 'ntuser.officemru',
  group: NU,
  section: 'Files and folders',
  label: 'Office recent files',
  description: 'Files and folders recently opened in Word, Excel, PowerPoint and other Office apps, with times.',
  run(ctx) {
    const rows: Row[] = [];
    for (const { ver, key } of officeKeys(ctx)) {
      for (const app of key.subkeys()) {
        const lists: [RegKey, string][] = [];
        for (const n of ['File MRU', 'Place MRU']) {
          const direct = app.subkey(n);
          if (direct) lists.push([direct, n]);
        }
        for (const u of app.subkey('User MRU')?.subkeys() || []) {
          for (const n of ['File MRU', 'Place MRU']) {
            const k = u.subkey(n);
            if (k) lists.push([k, `${n} (${u.name})`]);
          }
        }
        for (const [k, list] of lists) {
          for (const v of k.values().filter((x) => /^Item \d+$/i.test(x.name)).sort((a, b) => Number(a.name.slice(5)) - Number(b.name.slice(5)))) {
            const m = parseOfficeMru(str(k, v.name));
            rows.push(row(ctx, k, `${k.offset}:${v.name}`, { version: `${ver} (${OFFICE_VERSIONS[ver] || '?'})`, app: app.name, list, item: v.name, path: m.path, time: m.time }, v.name));
          }
        }
      }
    }
    if (!rows.length) return notFound('Office recent files', 'Software\\Microsoft\\Office');
    rows.sort((a, b) => b.cells.time.localeCompare(a.cells.time));
    return table('Office recent files', [col('version', 'Office'), col('app', 'App'), col('list', 'List'), col('item', 'Item'), col('path', 'Path', true), col('time', 'Last opened (UTC)', true)], rows, ['Times come from the [T...] field in each entry. The User MRU key name is the signed-in account (e.g. LiveId_...).']);
  },
};

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

const officeTrust: BookmarkDef = {
  id: 'ntuser.officetrust',
  group: NU,
  section: 'Files and folders',
  label: 'Office trusted documents',
  description: 'Documents where the user clicked Enable Editing or Enable Content (macros), with the time.',
  run(ctx) {
    const rows: Row[] = [];
    for (const { ver, key } of officeKeys(ctx)) {
      for (const app of key.subkeys()) {
        const k = app.subkey('Security')?.subkey('Trusted Documents')?.subkey('TrustRecords');
        if (!k) continue;
        for (const v of k.values()) {
          const d = v.data();
          const flag = d.length >= 4 ? u32(d, d.length - 4) : 0;
          const r = row(ctx, k, `${k.offset}:${v.name}`, {
            version: ver,
            app: app.name,
            document: safeDecode(v.name.replace(/^file:\/\/\//i, '').replace(/\//g, '\\')),
            trusted: d.length >= 8 ? filetimeToString(filetimeFromBytes(d)) : '',
            action: flag === 0x7fffffff ? 'Enabled content (macros)' : 'Enabled editing',
            flag: `0x${flag.toString(16).toUpperCase().padStart(8, '0')}`,
          }, v.name);
          if (flag === 0x7fffffff) r.tone = 'warn';
          rows.push(r);
        }
      }
    }
    if (!rows.length) return notFound('Office trusted documents', 'Software\\Microsoft\\Office\\<version>\\<app>\\Security\\Trusted Documents\\TrustRecords');
    rows.sort((a, b) => b.cells.trusted.localeCompare(a.cells.trusted));
    return table('Office trusted documents', [col('version', 'Office'), col('app', 'App'), col('document', 'Document', true), col('trusted', 'Trusted at (UTC)', true), col('action', 'Action'), col('flag', 'Last DWORD', true)], rows, ['A last DWORD of 0x7FFFFFFF means the user enabled macros (highlighted); other values are Enable Editing.']);
  },
};

const officeIds: BookmarkDef = {
  id: 'ntuser.officeidentity',
  group: NU,
  section: 'Accounts',
  label: 'Office signed-in accounts',
  description: 'Email addresses and names of accounts signed in to Office.',
  run(ctx) {
    const rows: Row[] = [];
    for (const { ver, key } of officeKeys(ctx)) {
      const ids = key.subkey('Common')?.subkey('Identity');
      if (!ids) continue;
      for (const i of ids.subkey('Identities')?.subkeys() || []) {
        rows.push(row(ctx, i, `${i.offset}`, { version: ver, email: str(i, 'EmailAddress') || str(i, 'SignInName'), name: str(i, 'FriendlyName'), provider: str(i, 'ProviderId'), id: i.name, lastWrite: lastWrite(i) }, 'EmailAddress'));
      }
      if (ids.value('ADUserName')) rows.push(row(ctx, ids, 'ad', { version: ver, email: str(ids, 'ADUserName'), name: '', provider: 'Active Directory', id: '', lastWrite: lastWrite(ids) }, 'ADUserName'));
    }
    if (!rows.length) return notFound('Office signed-in accounts', 'Software\\Microsoft\\Office\\<version>\\Common\\Identity');
    return table('Office signed-in accounts', [col('version', 'Office'), col('email', 'Email / sign-in'), col('name', 'Name'), col('provider', 'Provider'), col('id', 'Identity key', true), col('lastWrite', 'Key last write (UTC)', true)], rows);
  },
};

const startupApproved: BookmarkDef = {
  id: 'ntuser.startupapproved',
  group: NU,
  section: 'Persistence',
  label: 'Startup programs (enabled/disabled)',
  description: 'Whether each of this user\'s startup entries is enabled, and when it was disabled.',
  run(ctx) {
    const rows: Row[] = [];
    if (!startupApprovedRows(ctx, CV, rows)) return notFound('Startup programs', `${EXPLORER}\\StartupApproved`);
    return table('Startup programs (user)', STARTUP_COLUMNS, rows, ['An odd first byte means the entry was turned off; the time is when.']);
  },
};

const consent: BookmarkDef = {
  id: 'ntuser.consent',
  group: NU,
  section: 'Execution',
  label: 'Microphone, webcam and location use',
  description: 'Apps this user ran that used the microphone, webcam, location and other capabilities, with times.',
  run(ctx) {
    const rows: Row[] = [];
    if (!consentRows(ctx, CV, rows)) return notFound('Capability use', `${CV}\\CapabilityAccessManager\\ConsentStore`);
    rows.sort((a, b) => b.cells.start.localeCompare(a.cells.start));
    return table('Microphone, webcam and location use (user)', CONSENT_COLUMNS, rows, [CONSENT_NOTE]);
  },
};

const taskband: BookmarkDef = {
  id: 'ntuser.taskband',
  group: NU,
  section: 'Execution',
  label: 'Pinned taskbar items',
  description: 'Shortcuts pinned to the taskbar, read from Taskband\\Favorites.',
  run(ctx) {
    const path = `${EXPLORER}\\Taskband`;
    const k = ctx.hive.get(path);
    if (!k) return notFound('Pinned taskbar items', path);
    const fav = k.value('Favorites');
    const rows: Row[] = [];
    if (fav) {
      const seen = new Set<string>();
      for (const s of utf16Strings(fav.data(), 5)) {
        if (!/\.lnk$/i.test(s) || seen.has(s.toLowerCase())) continue;
        seen.add(s.toLowerCase());
        rows.push(row(ctx, k, `${rows.length}`, { order: String(rows.length), item: s }, 'Favorites'));
      }
    }
    const resolve = k.value('FavoritesResolve');
    const notes = [`Key last write (UTC) ${lastWrite(k)}: the last time the pinned items changed.`];
    if (resolve) notes.push('FavoritesResolve holds the link targets; open the value to see its bytes.');
    return table('Pinned taskbar items', [col('order', 'Order'), col('item', 'Shortcut')], rows, notes, path);
  },
};

const appCompatFlags: BookmarkDef = {
  id: 'ntuser.appcompatflags',
  group: NU,
  section: 'Execution',
  label: 'AppCompatFlags',
  description: 'Programs recorded by the Program Compatibility Assistant, and programs set to run in compatibility mode or as admin.',
  run(ctx) {
    const base = 'Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags';
    const rows: Row[] = [];
    for (const [sub, label] of [['Compatibility Assistant\\Store', 'PCA store'], ['Compatibility Assistant\\Persisted', 'PCA persisted'], ['Layers', 'Layers']]) {
      const k = ctx.hive.get(`${base}\\${sub}`);
      if (!k) continue;
      for (const v of k.values()) {
        rows.push(row(ctx, k, `${k.offset}:${v.name}`, { source: label, program: v.name, data: sub === 'Layers' ? str(k, v.name) : '', lastWrite: lastWrite(k) }, v.name));
      }
    }
    if (!rows.length) return notFound('AppCompatFlags', base);
    return table('AppCompatFlags', [col('source', 'Source'), col('program', 'Program', true), col('data', 'Compatibility flags', true), col('lastWrite', 'Key last write (UTC)', true)], rows, ['A PCA entry means the program ran on this system. Layers flags like RUNASADMIN show settings chosen for a program.'], base);
  },
};

const sysinternals: BookmarkDef = {
  id: 'ntuser.sysinternals',
  group: NU,
  section: 'Execution',
  label: 'Sysinternals tools run',
  description: 'Sysinternals tools whose license was accepted by this user (EulaAccepted), which means they ran.',
  run(ctx) {
    const path = 'Software\\Sysinternals';
    const k = ctx.hive.get(path);
    if (!k) return notFound('Sysinternals tools run', path);
    const rows = k.subkeys().map((t) => row(ctx, t, `${t.offset}`, { tool: t.name, eula: t.value('EulaAccepted') ? (num(t, 'EulaAccepted') ? 'Yes' : 'No') : '', lastWrite: lastWrite(t) }, 'EulaAccepted'));
    rows.sort((a, b) => b.cells.lastWrite.localeCompare(a.cells.lastWrite));
    return table('Sysinternals tools run', [col('tool', 'Tool'), col('eula', 'EULA accepted'), col('lastWrite', 'Key last write (UTC, usually first run)', true)], rows, ['Tools like PsExec, ProcDump and SDelete are common in attacks. Copies of these tools renamed by an attacker still write their usual key name.'], path);
  },
};

const regedit: BookmarkDef = {
  id: 'ntuser.regedit',
  group: NU,
  section: 'Execution',
  label: 'Regedit last key and favorites',
  description: 'The last key this user had open in Registry Editor, and their regedit favorites.',
  run(ctx) {
    const path = `${CV}\\Applets\\Regedit`;
    const k = ctx.hive.get(path);
    if (!k) return notFound('Regedit last key', path);
    const rows: Row[] = [];
    if (k.value('LastKey')) rows.push(row(ctx, k, 'LastKey', { kind: 'Last key viewed', name: '', value: str(k, 'LastKey'), lastWrite: lastWrite(k) }, 'LastKey'));
    const fav = k.subkey('Favorites');
    for (const v of fav?.values() || []) rows.push(row(ctx, fav!, `fav:${v.name}`, { kind: 'Favorite', name: v.name, value: str(fav, v.name), lastWrite: lastWrite(fav) }, v.name));
    return table('Regedit last key and favorites', [col('kind', 'Kind'), col('name', 'Name'), col('value', 'Key', true), col('lastWrite', 'Key last write (UTC)', true)], rows, ['The key last-write time is about when regedit was last closed.'], path);
  },
};

const shellFolders: BookmarkDef = {
  id: 'ntuser.shellfolders',
  group: NU,
  section: 'Files and folders',
  label: 'User shell folders',
  description: 'Where this user\'s Desktop, Documents, Downloads and other folders point, including redirection to OneDrive or a server.',
  run(ctx) {
    const path = `${EXPLORER}\\User Shell Folders`;
    const k = ctx.hive.get(path);
    if (!k) return notFound('User shell folders', path);
    const rows = k.values().map((v) => {
      const val = str(k, v.name);
      const r = row(ctx, k, v.name, { folder: v.name, path: val }, v.name);
      if (!/^%USERPROFILE%/i.test(val) && !/^%(APPDATA|LOCALAPPDATA)%/i.test(val)) r.tone = 'warn';
      return r;
    });
    return table('User shell folders', [col('folder', 'Folder'), col('path', 'Points to', true)], rows, [`Folders that point outside the profile (e.g. OneDrive, a network share) are highlighted. Key last write ${lastWrite(k)}.`], path);
  },
};

export const NTUSER_BOOKMARKS_2: BookmarkDef[] = [
  runMru, typedUrls, comDlg, recentApps, featureUsage, mountPoints, mappedDrives, rdp, officeMru, officeTrust, officeIds, startupApproved, consent, taskband, appCompatFlags, sysinternals, regedit, shellFolders,
];
