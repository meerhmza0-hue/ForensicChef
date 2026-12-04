/**
 * Batch A from the Windows Registry Forensics (Carvey, 2nd ed.) review:
 * autostart locations not covered by the earlier bookmarks.
 * Everything is read only and shown as stored. Key last write times are
 * FILETIMEs that Windows stores in UTC.
 */
import type { Row } from '../../../core/plugin';
import type { RegKey } from '../hive';
import { decodeValue, regMultiString } from '../values';
import {
  col, controlSets, currentControlSet, lastWrite, notFound, num, qwordTime, row, str, table,
  type BookmarkCtx, type BookmarkDef,
} from './util';

const NT = 'Microsoft\\Windows NT\\CurrentVersion';
const CV = 'Microsoft\\Windows\\CurrentVersion';
const VIEWS: [string, string][] = [['', '64-bit / native'], ['WOW6432Node\\', '32-bit']];

/** Default value of Classes\CLSID\{x}\InprocServer32 (and the CLSID's own name), in the same view. */
function clsidInfo(ctx: BookmarkCtx, prefix: string, clsid: string): { name: string; dll: string; key?: RegKey } {
  const k = ctx.hive.get(`${prefix}Classes\\CLSID\\${clsid}`) || ctx.hive.get(`Classes\\CLSID\\${clsid}`);
  return { name: str(k, ''), dll: str(k?.subkey('InprocServer32'), ''), key: k };
}

/** True when a DLL path names a folder (has a backslash), so no search order is needed to find it. */
function hasPath(dll: string): boolean {
  return /[\\/]/.test(dll);
}

// ---------- SOFTWARE ----------

const appCompatSdb: BookmarkDef = {
  id: 'software.shimdb',
  group: 'SOFTWARE',
  section: 'Persistence',
  label: 'Installed shim databases',
  description: 'AppCompatFlags Custom and InstalledSDB: programs "fixed" by a shim database (.sdb), a known persistence method.',
  run(ctx) {
    const base = `${NT}\\AppCompatFlags`;
    const custom = ctx.hive.get(`${base}\\Custom`);
    const installed = ctx.hive.get(`${base}\\InstalledSDB`);
    if (!custom && !installed) return notFound('Installed shim databases', `${base}\\Custom, InstalledSDB`);
    const rows: Row[] = [];
    const used = new Set<string>();
    const sdbRow = (guid: string) => installed?.subkey(guid);
    for (const app of custom?.subkeys() || []) {
      for (const v of app.values()) {
        const guid = v.name.replace(/\.sdb$/i, '');
        used.add(guid.toLowerCase());
        const db = sdbRow(guid);
        const r = row(ctx, app, `${app.offset}:${v.name}`, {
          program: app.name,
          entry: v.name,
          path: str(db, 'DatabasePath'),
          description: str(db, 'DatabaseDescription'),
          installed: qwordTime(db, 'DatabaseInstallTimeStamp'),
          lastWrite: lastWrite(app),
        }, v.name);
        r.tone = 'warn';
        rows.push(r);
      }
    }
    for (const db of installed?.subkeys() || []) {
      if (used.has(db.name.toLowerCase())) continue;
      rows.push(row(ctx, db, `${db.offset}`, {
        program: '',
        entry: db.name,
        path: str(db, 'DatabasePath'),
        description: str(db, 'DatabaseDescription'),
        installed: qwordTime(db, 'DatabaseInstallTimeStamp'),
        lastWrite: lastWrite(db),
      }, 'DatabasePath'));
    }
    return table(
      'Installed shim databases',
      [
        col('program', 'Program (Custom subkey)'), col('entry', 'Database entry', true), col('path', 'Database path', true),
        col('description', 'Description'), col('installed', 'DatabaseInstallTimeStamp (FILETIME, time zone not documented)', true),
        col('lastWrite', 'Key last write (UTC)', true),
      ],
      rows,
      [
        'Each Custom\\<program> value names a database under InstalledSDB. The program is "fixed" by that .sdb file every time it runs. Microsoft uses this for real patches, and malware has used it to persist (Ch. 3).',
        'DatabaseInstallTimeStamp is shown as a FILETIME with no time zone tag, because Microsoft does not document which clock it uses.',
      ],
      base,
    );
  },
};

const appInit: BookmarkDef = {
  id: 'software.appinit',
  group: 'SOFTWARE',
  section: 'Persistence',
  label: 'AppInit_DLLs',
  description: 'DLLs loaded into every GUI program, and whether loading them is switched on.',
  run(ctx) {
    const rows: Row[] = [];
    let found = false;
    for (const [prefix, view] of VIEWS) {
      const k = ctx.hive.get(`${prefix}${NT}\\Windows`);
      if (!k) continue;
      found = true;
      for (const [n, label] of [['AppInit_DLLs', 'DLLs'], ['LoadAppInit_DLLs', 'Loading switched on'], ['RequireSignedAppInit_DLLs', 'Signed DLLs only']]) {
        const v = k.value(n);
        if (!v) continue;
        const isNum = n !== 'AppInit_DLLs';
        const n2 = num(k, n);
        const value = isNum ? (n2 === undefined ? '' : `${n2} (${n2 ? 'Yes' : 'No'})`) : str(k, n);
        const r = row(ctx, k, `${k.offset}:${n}`, { view, setting: `${n} · ${label}`, value, lastWrite: lastWrite(k) }, n);
        if (n === 'AppInit_DLLs' && value.trim()) r.tone = 'warn';
        rows.push(r);
      }
    }
    if (!found) return notFound('AppInit_DLLs', `${NT}\\Windows`);
    return table(
      'AppInit_DLLs',
      [col('view', 'View'), col('setting', 'Value'), col('value', 'Data', true), col('lastWrite', 'Key last write (UTC)', true)],
      rows,
      [
        'DLLs in AppInit_DLLs (comma or space separated) are loaded into every program that loads user32.dll. From Windows 7, LoadAppInit_DLLs switches this on (1) or off (0), and RequireSignedAppInit_DLLs allows only signed DLLs (Ch. 3).',
        'An empty AppInit_DLLs is normal.',
      ],
    );
  },
};

const winlogonNotify: BookmarkDef = {
  id: 'software.winlogonnotify',
  group: 'SOFTWARE',
  section: 'Persistence',
  label: 'Winlogon Notify packages',
  description: 'DLLs that Winlogon notifies at logon, logoff, lock, unlock and screensaver start.',
  run(ctx) {
    const path = `${NT}\\Winlogon\\Notify`;
    const rows: Row[] = [];
    let found = false;
    for (const [prefix, view] of VIEWS) {
      const k = ctx.hive.get(`${prefix}${path}`);
      if (!k) continue;
      found = true;
      for (const p of k.subkeys()) {
        const events = p.values().filter((v) => !/^(DllName|Asynchronous|Impersonate|SafeMode)$/i.test(v.name)).map((v) => `${v.name}=${str(p, v.name)}`);
        rows.push(row(ctx, p, `${p.offset}`, { view, name: p.name, dll: str(p, 'DllName'), events: events.join(', '), lastWrite: lastWrite(p) }, 'DllName'));
      }
    }
    if (!found) return notFound('Winlogon Notify packages', path);
    return table(
      'Winlogon Notify packages',
      [col('view', 'View'), col('name', 'Package'), col('dll', 'DllName', true), col('events', 'Event handlers', true), col('lastWrite', 'Key last write (UTC)', true)],
      rows,
      ['Each package DLL is loaded by Winlogon and called on logon, logoff, lock, unlock and screensaver events. Malware such as Virtumonde has used this key (Ch. 3). Windows Vista and later no longer use Notify packages, so entries there are worth a look.'],
      path,
    );
  },
};

const shellExt: BookmarkDef = {
  id: 'software.shellext',
  group: 'SOFTWARE',
  section: 'Persistence',
  label: 'Approved shell extensions',
  description: 'Shell extensions Explorer loads, joined to their DLL. DLLs given without a folder are marked.',
  run(ctx) {
    const rows: Row[] = [];
    let found = false;
    for (const [prefix, view] of VIEWS) {
      const k = ctx.hive.get(`${prefix}${CV}\\Shell Extensions\\Approved`);
      if (!k) continue;
      found = true;
      for (const v of k.values()) {
        if (!v.name.startsWith('{')) continue;
        const info = clsidInfo(ctx, prefix, v.name);
        const r = row(ctx, k, `${k.offset}:${v.name}`, {
          view,
          clsid: v.name,
          name: str(k, v.name) || info.name,
          dll: info.dll,
          explicit: info.dll ? (hasPath(info.dll) ? 'Yes' : 'No') : '',
          lastWrite: lastWrite(k),
        }, v.name);
        if (info.dll && !hasPath(info.dll)) r.tone = 'warn';
        rows.push(r);
      }
    }
    if (!found) return notFound('Approved shell extensions', `${CV}\\Shell Extensions\\Approved`);
    rows.sort((a, b) => (a.cells.explicit === b.cells.explicit ? 0 : a.cells.explicit === 'No' ? -1 : 1));
    return table(
      'Approved shell extensions',
      [
        col('view', 'View'), col('clsid', 'CLSID', true), col('name', 'Name'), col('dll', 'DLL (InprocServer32)', true),
        col('explicit', 'Folder given'), col('lastWrite', 'Approved key last write (UTC)', true),
      ],
      rows,
      [
        'Explorer loads these when the shell starts. A DLL given without a folder is found by DLL search order, which starts in C:\\Windows (Explorer\'s own folder), so a DLL of the same name placed there loads instead (Ch. 3). Several Windows extensions are listed without a folder, so "No" is a place to check, not proof.',
        'The DLL comes from Classes\\CLSID in this hive. An empty DLL means the CLSID is not registered here.',
      ],
    );
  },
};

const bho: BookmarkDef = {
  id: 'software.bho',
  group: 'SOFTWARE',
  section: 'Persistence',
  label: 'Browser Helper Objects',
  description: 'Internet Explorer add-ons (BHOs), joined to their DLL.',
  run(ctx) {
    const rows: Row[] = [];
    let found = false;
    for (const [prefix, view] of VIEWS) {
      const k = ctx.hive.get(`${prefix}${CV}\\Explorer\\Browser Helper Objects`);
      if (!k) continue;
      found = true;
      for (const b of k.subkeys()) {
        const info = clsidInfo(ctx, prefix, b.name);
        rows.push(row(ctx, b, `${b.offset}`, { view, clsid: b.name, name: str(b, '') || info.name, dll: info.dll, lastWrite: lastWrite(b) }));
      }
    }
    if (!found) return notFound('Browser Helper Objects', `${CV}\\Explorer\\Browser Helper Objects`);
    return table(
      'Browser Helper Objects',
      [col('view', 'View'), col('clsid', 'CLSID', true), col('name', 'Name'), col('dll', 'DLL (InprocServer32)', true), col('lastWrite', 'BHO key last write (UTC)', true)],
      rows,
      ['BHOs are loaded by Internet Explorer. Adware and toolbars often install one (Ch. 3).'],
    );
  },
};

const svchost: BookmarkDef = {
  id: 'software.svchost',
  group: 'SOFTWARE',
  section: 'Persistence',
  label: 'Svchost groups',
  description: 'Which services each svchost.exe group is allowed to host.',
  run(ctx) {
    const path = `${NT}\\Svchost`;
    const k = ctx.hive.get(path);
    if (!k) return notFound('Svchost groups', path);
    const rows: Row[] = [];
    for (const v of k.values()) {
      const services = v.type === 7 ? regMultiString(v.data()) : [decodeValue(v.type, v.data()).display];
      rows.push(row(ctx, k, `${k.offset}:${v.name}`, { group: v.name, services: services.filter(Boolean).join(', '), count: String(services.filter(Boolean).length), lastWrite: lastWrite(k) }, v.name));
    }
    return table(
      'Svchost groups',
      [col('group', 'Group (svchost -k)'), col('services', 'Services', true), col('count', 'Count'), col('lastWrite', 'Key last write (UTC)', true)],
      rows,
      ['A service runs inside svchost.exe only if it is listed in a group here. Compare with the services that have a ServiceDll in the SYSTEM hive (Services and drivers). A name that is not a real service is a lead (Ch. 3).'],
      path,
    );
  },
};

// ---------- SYSTEM ----------

const legacy: BookmarkDef = {
  id: 'system.legacy',
  group: 'SYSTEM',
  section: 'Persistence',
  label: 'LEGACY_* service keys',
  description: 'Enum\\Root\\LEGACY_* keys, created when a service or driver runs (mainly Windows XP and 2003).',
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const path = `${ccs}\\Enum\\Root`;
    const k = ctx.hive.get(path);
    if (!k) return notFound('LEGACY_* service keys', path);
    const rows: Row[] = [];
    for (const l of k.subkeys()) {
      if (!/^LEGACY_/i.test(l.name)) continue;
      const z = l.subkey('0000');
      rows.push(row(ctx, l, `${l.offset}`, {
        name: l.name.slice(7),
        service: str(z, 'Service'),
        desc: str(z, 'DeviceDesc'),
        first: lastWrite(l),
        last: lastWrite(z),
      }));
    }
    rows.sort((a, b) => a.cells.first.localeCompare(b.cells.first));
    return table(
      'LEGACY_* service keys',
      [
        col('name', 'Service (from key name)'), col('service', 'Service value'), col('desc', 'Description'),
        col('first', 'LEGACY_ key last write (UTC)', true), col('last', '0000 key last write (UTC)', true),
      ],
      rows,
      [
        rows.length
          ? 'On Windows XP and 2003 the LEGACY_ key\'s last write was seen close to the first time the service ran, and the 0000 key\'s close to the last time. The author did not see the same link on Windows 7 (Ch. 3). Treat these as leads to check against event logs and file times.'
          : 'No LEGACY_* keys in this control set.',
        `Control set: ${ccs}. Sorted by LEGACY_ key last write, oldest first.`,
      ],
      path,
    );
  },
};

const routes: BookmarkDef = {
  id: 'system.routes',
  group: 'SYSTEM',
  section: 'Persistence',
  label: 'Persistent routes',
  description: 'Network routes added with "route add -p", which stay after reboot.',
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const rows: Row[] = [];
    let found = false;
    for (const svc of ['Tcpip', 'Tcpip6']) {
      const k = ctx.hive.get(`${ccs}\\Services\\${svc}\\Parameters\\PersistentRoutes`);
      if (!k) continue;
      found = true;
      for (const v of k.values()) {
        const p = svc === 'Tcpip' ? v.name.split(',') : [];
        rows.push(row(ctx, k, `${k.offset}:${v.name}`, {
          proto: svc === 'Tcpip' ? 'IPv4' : 'IPv6',
          entry: v.name,
          dest: p[0] || '',
          mask: p[1] || '',
          gateway: p[2] || '',
          metric: p[3] || '',
          lastWrite: lastWrite(k),
        }, v.name));
      }
    }
    if (!found) return notFound('Persistent routes', `${ccs}\\Services\\Tcpip\\Parameters\\PersistentRoutes`);
    return table(
      'Persistent routes',
      [
        col('proto', 'Protocol'), col('entry', 'Value name (as stored)', true), col('dest', 'Destination', true), col('mask', 'Mask', true),
        col('gateway', 'Gateway', true), col('metric', 'Metric'), col('lastWrite', 'Key last write (UTC)', true),
      ],
      rows,
      [
        'Each value name is destination,mask,gateway,metric for IPv4. Malware such as Backdoor.Rohimafo added routes to block update sites; businesses also add them on purpose.',
        `Control set: ${ccs}. IPv6 names are shown as stored, not split.`,
      ],
    );
  },
};

const SVC_FIELDS: [string, string][] = [['ImagePath', 'Image path'], ['ServiceDll', 'Service DLL'], ['Start', 'Start'], ['ObjectName', 'Account']];

function svcField(s: RegKey, f: string): string {
  if (f === 'ServiceDll') return str(s.subkey('Parameters'), 'ServiceDll') || str(s, 'ServiceDll');
  if (f === 'Start') {
    const n = num(s, 'Start');
    return n === undefined ? '' : String(n);
  }
  return str(s, f);
}

const servicesDiff: BookmarkDef = {
  id: 'system.servicesdiff',
  group: 'SYSTEM',
  section: 'Persistence',
  label: 'Services: differences between control sets',
  description: 'Services added, removed or changed in the current control set compared with the other control sets.',
  run(ctx) {
    const sets = controlSets(ctx.hive);
    const cur = sets[0];
    const curSvc = ctx.hive.get(`${cur}\\Services`);
    if (!curSvc) return notFound('Services: differences between control sets', `${cur}\\Services`);
    const rows: Row[] = [];
    const curMap = new Map(curSvc.subkeys().map((s) => [s.name.toLowerCase(), s]));
    for (const other of sets.slice(1)) {
      const o = ctx.hive.get(`${other}\\Services`);
      if (!o) continue;
      const oMap = new Map(o.subkeys().map((s) => [s.name.toLowerCase(), s]));
      for (const [n, s] of curMap) {
        const os = oMap.get(n);
        if (!os) {
          const r = row(ctx, s, `${s.offset}:${other}`, { service: s.name, change: `Only in ${cur}`, field: 'Image path', current: str(s, 'ImagePath'), other: '', compared: other, curWrite: lastWrite(s), otherWrite: '' });
          r.tone = 'warn';
          rows.push(r);
          continue;
        }
        for (const [f, label] of SVC_FIELDS) {
          const a = svcField(s, f);
          const b = svcField(os, f);
          if (a !== b) {
            const r = row(ctx, s, `${s.offset}:${other}:${f}`, { service: s.name, change: 'Changed', field: label, current: a, other: b, compared: other, curWrite: lastWrite(s), otherWrite: lastWrite(os) });
            if (f !== 'Start') r.tone = 'warn';
            rows.push(r);
          }
        }
      }
      for (const [n, os] of oMap) {
        if (curMap.has(n)) continue;
        rows.push(row(ctx, os, `${os.offset}:${other}`, { service: os.name, change: `Only in ${other}`, field: 'Image path', current: '', other: str(os, 'ImagePath'), compared: other, curWrite: '', otherWrite: lastWrite(os) }));
      }
    }
    const notes = [
      sets.length < 2
        ? `Only one control set (${cur}) in this hive, so there is nothing to compare.`
        : `Current control set ${cur} compared with ${sets.slice(1).join(', ')}. The other set is usually the "last known good" copy, so a difference shows a change made after that copy was saved.`,
      'Start is shown as the number Windows stores (0 boot, 1 system, 2 automatic, 3 manual, 4 disabled).',
    ];
    return table(
      'Services: differences between control sets',
      [
        col('service', 'Service'), col('change', 'Change'), col('field', 'Field'), col('current', `In ${cur}`, true), col('other', 'In other set', true),
        col('compared', 'Other set'), col('curWrite', 'Current key last write (UTC)', true), col('otherWrite', 'Other key last write (UTC)', true),
      ],
      rows,
      notes,
    );
  },
};

// ---------- NTUSER ----------

const userLoad: BookmarkDef = {
  id: 'ntuser.loadrun',
  group: 'NTUSER',
  section: 'Persistence',
  label: 'Windows load and run values',
  description: 'The older "load" and "run" autostart values, and a per-user Winlogon shell.',
  run(ctx) {
    const rows: Row[] = [];
    const add = (path: string, names: string[]) => {
      const k = ctx.hive.get(path);
      if (!k) return;
      for (const n of names) {
        const v = k.value(n);
        if (!v) continue;
        const value = str(k, n);
        const r = row(ctx, k, `${k.offset}:${n}`, { key: path, name: n, value, lastWrite: lastWrite(k) }, n);
        if (value.trim()) r.tone = 'warn';
        rows.push(r);
      }
    };
    add(`Software\\${NT}\\Windows`, ['load', 'run']);
    add(`Software\\${NT}\\Winlogon`, ['Shell']);
    return table(
      'Windows load and run values',
      [col('key', 'Key'), col('name', 'Value'), col('value', 'Data', true), col('lastWrite', 'Key last write (UTC)', true)],
      rows,
      [
        rows.length
          ? 'Programs in "load" and "run" start when this user logs on, like the Run key. They are an older location that malware still uses (Ch. 4). A per-user Winlogon Shell replaces Explorer for this user.'
          : 'No load, run or per-user Shell values in this hive.',
      ],
    );
  },
};

export const SOFTWARE_PERSISTENCE: BookmarkDef[] = [appCompatSdb, appInit, winlogonNotify, shellExt, bho, svchost];
export const SYSTEM_PERSISTENCE: BookmarkDef[] = [legacy, routes, servicesDiff];
export const NTUSER_PERSISTENCE: BookmarkDef[] = [userLoad];
