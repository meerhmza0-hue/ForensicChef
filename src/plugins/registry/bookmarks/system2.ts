/** SYSTEM hive bookmarks added from the Kroll batch review (Tier A). */
import type { Row } from '../../../core/plugin';
import { hex } from '../../../core/bytes';
import { filetimeFromBytes, filetimeToString, unixToString } from '../../../core/time';
import type { RegKey } from '../hive';
import { decodeValue, regMultiString } from '../values';
import { parseShimCache } from './shimcache';
import {
  col, controlSets, currentControlSet, filetimeValue, lastWrite, notFound, num, propertyTable, qwordTime, row, str, table,
  type BookmarkCtx, type BookmarkDef,
} from './util';

const S = 'SYSTEM';

function ccsKey(ctx: BookmarkCtx, sub: string): { ccs: string; path: string; key: RegKey | undefined } {
  const ccs = currentControlSet(ctx.hive);
  const path = `${ccs}\\${sub}`;
  return { ccs, path, key: ctx.hive.get(path) };
}

const shimcache: BookmarkDef = {
  id: 'system.shimcache',
  group: S,
  section: 'Execution',
  label: 'AppCompatCache (ShimCache)',
  description: 'Programs Windows checked for compatibility shims, with file last-modified times, newest entry first.',
  run(ctx) {
    const rows: Row[] = [];
    const notes: string[] = [];
    let found = false;
    for (const ccs of controlSets(ctx.hive)) {
      const k = ctx.hive.get(`${ccs}\\Control\\Session Manager\\AppCompatCache`);
      const v = k?.value('AppCompatCache');
      if (!k || !v) continue;
      found = true;
      const r = parseShimCache(v.data());
      notes.push(`${ccs}: ${r.format}, ${r.entries.length} entries, key last write ${lastWrite(k)}.`);
      for (const w of r.warnings) notes.push(`${ccs}: ${w}`);
      for (const e of r.entries) {
        rows.push({
          ...row(ctx, k, `${ccs}:${e.position}`, {
            controlSet: ccs,
            position: String(e.position),
            path: e.path,
            lastModified: e.lastModified,
            executed: e.executed,
          }, 'AppCompatCache'),
          bytes: undefined,
        });
      }
    }
    if (!found) return notFound('AppCompatCache', `${currentControlSet(ctx.hive)}\\Control\\Session Manager\\AppCompatCache`);
    notes.push(
      'Position 0 is the most recent entry. The time is the file\'s last-modified time from the file system, not when it ran.',
      '"Executed" is the insert flag kept by Vista, 7 and 8.x caches (Eric\'s AppCompatCacheParser shows NA for Vista). Windows 10 and 11 do not record it, and there an entry does not prove the program ran.',
      'The NT prefix \\??\\ is removed from paths, as in AppCompatCacheParser.',
      'The cache is written to the registry at shutdown, so entries from the last session may be missing.',
    );
    return table(
      'AppCompatCache (ShimCache)',
      [col('controlSet', 'Control set'), col('position', 'Position'), col('path', 'Path', true), col('lastModified', 'File last modified (UTC)', true), col('executed', 'Executed')],
      rows,
      notes,
    );
  },
};

function bamRows(ctx: BookmarkCtx, svc: 'bam' | 'dam', rows: Row[]): string[] {
  const found: string[] = [];
  for (const ccs of controlSets(ctx.hive).slice(0, 1)) {
    for (const sub of [`Services\\${svc}\\State\\UserSettings`, `Services\\${svc}\\UserSettings`]) {
      const path = `${ccs}\\${sub}`;
      const k = ctx.hive.get(path);
      if (!k) continue;
      found.push(path);
      for (const sidKey of k.subkeys()) {
        for (const v of sidKey.values()) {
          if (v.type !== 3) continue;
          const d = v.data();
          if (d.length < 8) continue;
          rows.push(
            row(ctx, sidKey, `${svc}:${sidKey.offset}:${v.name}`, {
              source: svc.toUpperCase(),
              sid: sidKey.name,
              program: v.name,
              lastRun: filetimeToString(filetimeFromBytes(d, 0)),
            }, v.name),
          );
        }
      }
    }
  }
  return found;
}

const bam: BookmarkDef = {
  id: 'system.bam',
  group: S,
  section: 'Execution',
  label: 'BAM / DAM',
  description: 'Background Activity Moderator: programs each user ran, with the last run time (Windows 10 1709 and later).',
  run(ctx) {
    const rows: Row[] = [];
    const found = [...bamRows(ctx, 'bam', rows), ...bamRows(ctx, 'dam', rows)];
    if (!found.length) return notFound('BAM / DAM', `${currentControlSet(ctx.hive)}\\Services\\bam\\State\\UserSettings`);
    rows.sort((a, b) => b.cells.lastRun.localeCompare(a.cells.lastRun));
    return table(
      'BAM / DAM',
      [col('source', 'Source'), col('sid', 'User SID', true), col('program', 'Program', true), col('lastRun', 'Last run (UTC)', true)],
      rows,
      ['Entries older than about a week are removed by Windows at boot. Device paths (\\Device\\HarddiskVolumeN) are as stored.', `Keys: ${found.join(', ')}`],
    );
  },
};

const START: Record<number, string> = { 0: 'Boot', 1: 'System', 2: 'Automatic', 3: 'Manual', 4: 'Disabled' };
function serviceType(t: number | undefined): string {
  if (t === undefined) return '';
  const parts: string[] = [];
  if (t & 0x1) parts.push('Kernel driver');
  if (t & 0x2) parts.push('File system driver');
  if (t & 0x4) parts.push('Adapter');
  if (t & 0x8) parts.push('Recognizer driver');
  if (t & 0x10) parts.push('Own process');
  if (t & 0x20) parts.push('Shared process');
  if (t & 0x40) parts.push('User service');
  if (t & 0x80) parts.push('User service instance');
  if (t & 0x100) parts.push('Interactive');
  return parts.join(', ') || `0x${t.toString(16)}`;
}

const services: BookmarkDef = {
  id: 'system.services',
  group: S,
  section: 'Persistence',
  label: 'Services and drivers',
  description: 'Every service and driver with its image path, start type, account and service DLL.',
  run(ctx) {
    const { ccs, path, key } = ccsKey(ctx, 'Services');
    if (!key) return notFound('Services', path);
    const rows: Row[] = [];
    for (const s of key.subkeys()) {
      const start = num(s, 'Start');
      const type = num(s, 'Type');
      const image = str(s, 'ImagePath');
      const dll = str(s.subkey('Parameters'), 'ServiceDll') || str(s, 'ServiceDll');
      if (start === undefined && type === undefined && !image) continue; // not a service (e.g. a settings key)
      const delayed = num(s, 'DelayedAutostart');
      const r = row(ctx, s, `${s.offset}`, {
        name: s.name,
        displayName: str(s, 'DisplayName'),
        image,
        serviceDll: dll,
        start: start === undefined ? '' : (START[start] || String(start)) + (delayed ? ' (delayed)' : ''),
        type: serviceType(type),
        account: str(s, 'ObjectName'),
        lastWrite: lastWrite(s),
      });
      const desc = str(s, 'Description');
      if (desc) r.details = [['Description', desc]];
      rows.push(r);
    }
    return table(
      'Services and drivers',
      [
        col('name', 'Service'), col('displayName', 'Display name'), col('image', 'Image path', true), col('serviceDll', 'Service DLL', true),
        col('start', 'Start'), col('type', 'Type'), col('account', 'Account'), col('lastWrite', 'Key last write (UTC)', true),
      ],
      rows,
      [`Control set: ${ccs}. Display names starting with "@" are resource strings stored in a DLL and are shown as stored.`],
      path,
    );
  },
};

const shutdown: BookmarkDef = {
  id: 'system.shutdown',
  group: S,
  section: 'System information',
  label: 'Last shutdown',
  description: 'The time Windows last shut down cleanly, and the shutdown count.',
  run(ctx) {
    const { ccs, path, key } = ccsKey(ctx, 'Control\\Windows');
    if (!key) return notFound('Last shutdown', path);
    const rows: Row[] = [];
    const t = filetimeValue(key.value('ShutdownTime'));
    if (key.value('ShutdownTime')) rows.push(row(ctx, key, 'ShutdownTime', { property: 'Last shutdown (UTC)', value: t || '(not set)' }, 'ShutdownTime'));
    const wd = ctx.hive.get(`${ccs}\\Control\\Watchdog\\Display`);
    const count = num(wd, 'ShutdownCount');
    if (wd && count !== undefined) rows.push(row(ctx, wd, 'ShutdownCount', { property: 'Shutdown count', value: String(count) }, 'ShutdownCount'));
    const crash = ctx.hive.get(`${ccs}\\Control\\CrashControl`);
    if (crash?.value('DumpFile')) rows.push(row(ctx, crash, 'DumpFile', { property: 'Crash dump file', value: str(crash, 'DumpFile') }, 'DumpFile'));
    return table('Last shutdown', [col('property', 'Property'), col('value', 'Value', true)], rows, [`Control set: ${ccs}.`], path);
  },
};

const controlSetsBm: BookmarkDef = {
  id: 'system.select',
  group: S,
  section: 'System information',
  label: 'Control sets',
  description: 'Which control set is current, default, failed and last known good.',
  run(ctx) {
    const k = ctx.hive.get('Select');
    if (!k) return notFound('Control sets', 'Select');
    const t = propertyTable(ctx, 'Control sets', k, [['Current', 'Current'], ['Default', 'Default'], ['Failed', 'Failed'], ['LastKnownGood', 'Last known good']]);
    t.notes = [`Control sets in this hive: ${controlSets(ctx.hive).sort().join(', ') || 'none'}. Bookmarks read the current one.`];
    return t;
  },
};

const sourceOs: BookmarkDef = {
  id: 'system.sourceos',
  group: S,
  section: 'System information',
  label: 'Previous Windows installs',
  description: 'Windows versions that were on this system before a feature upgrade (Setup\\Source OS).',
  run(ctx) {
    const setup = ctx.hive.get('Setup');
    if (!setup) return notFound('Previous Windows installs', 'Setup');
    const rows: Row[] = [];
    for (const k of setup.subkeys()) {
      if (!/^Source OS/i.test(k.name)) continue;
      const it = k.value('InstallTime');
      rows.push(
        row(ctx, k, `${k.offset}`, {
          key: k.name,
          product: str(k, 'ProductName'),
          version: str(k, 'DisplayVersion') || str(k, 'ReleaseId'),
          build: [str(k, 'CurrentBuild'), num(k, 'UBR')].filter((x) => x !== '' && x !== undefined).join('.'),
          installDate: unixToString(num(k, 'InstallDate') || 0),
          installTime: it ? filetimeValue(it) : '',
          owner: str(k, 'RegisteredOwner'),
          lastWrite: lastWrite(k),
        }),
      );
    }
    return table(
      'Previous Windows installs',
      [
        col('key', 'Key'), col('product', 'Product'), col('version', 'Version'), col('build', 'Build', true),
        col('installDate', 'Install date (UTC)', true), col('installTime', 'Install time (UTC)', true), col('owner', 'Registered owner'), col('lastWrite', 'Key last write (UTC)', true),
      ],
      rows,
      rows.length ? ['The date in the key name is shown as Windows wrote it. Its time zone is not documented, so it carries no time label.'] : ['No Source OS keys: no feature upgrade recorded in this hive.'],
      'Setup',
    );
  },
};

const setupInfo: BookmarkDef = {
  id: 'system.setup',
  group: S,
  section: 'System information',
  label: 'Boot volume and language',
  description: 'System partition, boot device and the language Windows was installed with.',
  run(ctx) {
    const rows: Row[] = [];
    const setup = ctx.hive.get('Setup');
    for (const [n, label] of [['SystemPartition', 'System partition'], ['OsLoaderPath', 'OS loader path'], ['SetupType', 'Setup type'], ['SystemSetupInProgress', 'Setup in progress'], ['CloneTag', 'Clone tag']]) {
      if (setup?.value(n)) rows.push(row(ctx, setup, n, { property: label, value: decodeValue(setup.value(n)!.type, setup.value(n)!.data()).display, source: 'Setup' }, n));
    }
    const { ccs } = ccsKey(ctx, '');
    const lang = ctx.hive.get(`${ccs}\\Control\\Nls\\Language`);
    for (const [n, label] of [['InstallLanguage', 'Install language'], ['Default', 'Default language']]) {
      const v = str(lang, n);
      if (lang && v) rows.push(row(ctx, lang, n, { property: label, value: `${v}${LANGS[v.toUpperCase()] ? ` (${LANGS[v.toUpperCase()]})` : ''}`, source: lang.path }, n));
    }
    const ctl = ctx.hive.get(`${ccs}\\Control`);
    for (const [n, label] of [['SystemBootDevice', 'Boot device'], ['FirmwareBootDevice', 'Firmware boot device']]) {
      if (ctl?.value(n)) rows.push(row(ctx, ctl, n, { property: label, value: str(ctl, n), source: ctl.path }, n));
    }
    if (!rows.length) return notFound('Boot volume and language', 'Setup');
    return table('Boot volume and language', [col('property', 'Property'), col('value', 'Value', true), col('source', 'Key', true)], rows);
  },
};

const LANGS: Record<string, string> = {
  '0409': 'English (United States)', '0809': 'English (United Kingdom)', '0420': 'Urdu (Pakistan)', '0401': 'Arabic (Saudi Arabia)',
  '0407': 'German (Germany)', '040C': 'French (France)', '0C0A': 'Spanish (Spain)', '0410': 'Italian (Italy)', '0419': 'Russian',
  '0804': 'Chinese (Simplified)', '0411': 'Japanese', '0412': 'Korean', '0416': 'Portuguese (Brazil)', '0413': 'Dutch', '041F': 'Turkish',
  '0429': 'Persian', '0439': 'Hindi',
};

const NET_CLASS = '{4d36e972-e325-11ce-bfc1-08002be10318}';
const adapters: BookmarkDef = {
  id: 'system.adapters',
  group: S,
  section: 'Network',
  label: 'Network adapters',
  description: 'Network adapter drivers, including any MAC address set by hand (NetworkAddress).',
  run(ctx) {
    const { ccs, path, key } = ccsKey(ctx, `Control\\Class\\${NET_CLASS}`);
    if (!key) return notFound('Network adapters', path);
    const rows: Row[] = [];
    for (const a of key.subkeys()) {
      if (!/^\d{4}$/.test(a.name)) continue;
      const mac = str(a, 'NetworkAddress');
      const r = row(ctx, a, `${a.offset}`, {
        index: a.name,
        description: str(a, 'DriverDesc'),
        provider: str(a, 'ProviderName'),
        version: str(a, 'DriverVersion'),
        date: str(a, 'DriverDate'),
        guid: str(a, 'NetCfgInstanceId'),
        component: str(a, 'ComponentId'),
        mac,
        lastWrite: lastWrite(a),
      });
      if (mac) r.tone = 'warn';
      rows.push(r);
    }
    return table(
      'Network adapters',
      [
        col('index', 'Index'), col('description', 'Description'), col('provider', 'Provider'), col('version', 'Driver version'), col('date', 'Driver date (no time zone)'),
        col('guid', 'NetCfgInstanceId', true), col('component', 'Component ID', true), col('mac', 'MAC set by hand', true), col('lastWrite', 'Key last write (UTC)', true),
      ],
      rows,
      [`Control set: ${ccs}. The NetCfgInstanceId matches the interface GUID in the Network interfaces bookmark. Rows with a hand-set MAC are highlighted.`],
      path,
    );
  },
};

const ipv6: BookmarkDef = {
  id: 'system.ipv6',
  group: S,
  section: 'Network',
  label: 'Network interfaces (IPv6)',
  description: 'Per-interface IPv6 (Tcpip6) settings as stored.',
  run(ctx) {
    const { ccs, path, key } = ccsKey(ctx, 'Services\\Tcpip6\\Parameters\\Interfaces');
    if (!key) return notFound('Network interfaces (IPv6)', path);
    const rows: Row[] = [];
    for (const i of key.subkeys()) {
      for (const v of i.values()) {
        rows.push(row(ctx, i, `${i.offset}:${v.name}`, { iface: i.name, name: v.name || '(default)', value: decodeValue(v.type, v.data()).display, lastWrite: lastWrite(i) }, v.name));
      }
      if (!i.values().length) rows.push(row(ctx, i, `${i.offset}`, { iface: i.name, name: '', value: '(no values)', lastWrite: lastWrite(i) }));
    }
    const params = ctx.hive.get(`${ccs}\\Services\\Tcpip6\\Parameters`);
    const duid = params?.value('Dhcpv6DUID');
    const notes = [`Control set: ${ccs}.`];
    if (duid) notes.push(`DHCPv6 DUID: ${hex(duid.data())}`);
    return table('Network interfaces (IPv6)', [col('iface', 'Interface', true), col('name', 'Value'), col('value', 'Data', true), col('lastWrite', 'Key last write (UTC)', true)], rows, notes, path);
  },
};

const SHARE_TYPES: Record<string, string> = { '0': 'Disk', '1': 'Printer', '2': 'Device', '3': 'IPC', '2147483648': 'Disk (admin)', '2147483651': 'IPC (admin)' };
const shares: BookmarkDef = {
  id: 'system.shares',
  group: S,
  section: 'Network',
  label: 'Network shares',
  description: 'Folders this computer shares on the network (LanmanServer\\Shares).',
  run(ctx) {
    const { ccs, path, key } = ccsKey(ctx, 'Services\\LanmanServer\\Shares');
    if (!key) return notFound('Network shares', path);
    const rows: Row[] = key.values().map((v) => {
      const kv: Record<string, string> = {};
      for (const line of v.type === 7 ? regMultiString(v.data()) : [str(key, v.name)]) {
        const i = line.indexOf('=');
        if (i > 0) kv[line.slice(0, i).toLowerCase()] = line.slice(i + 1);
      }
      return row(ctx, key, v.name, {
        name: v.name,
        path: kv.path || '',
        type: SHARE_TYPES[kv.type] || kv.type || '',
        remark: kv.remark || '',
        maxUses: kv.maxuses === '4294967295' ? 'Unlimited' : kv.maxuses || '',
        permissions: kv.permissions || '',
        csc: kv.cscflags || '',
      }, v.name);
    });
    return table(
      'Network shares',
      [col('name', 'Share'), col('path', 'Path', true), col('type', 'Type'), col('remark', 'Remark'), col('maxUses', 'Max users'), col('permissions', 'Permissions'), col('csc', 'Caching flags')],
      rows,
      [`Control set: ${ccs}. Default admin shares (C$, ADMIN$, IPC$) are not listed here unless they were created by hand. Key last write ${lastWrite(key)}.`],
      path,
    );
  },
};

function mac(name: string): string {
  return /^[0-9a-f]{12}$/i.test(name) ? name.match(/../g)!.join(':').toUpperCase() : name;
}

const bluetooth: BookmarkDef = {
  id: 'system.bluetooth',
  group: S,
  section: 'Devices',
  label: 'Bluetooth devices',
  description: 'Paired Bluetooth devices with name, address and last seen / connected times.',
  run(ctx) {
    const { ccs, path, key } = ccsKey(ctx, 'Services\\BTHPORT\\Parameters\\Devices');
    if (!key) return notFound('Bluetooth devices', path);
    const rows: Row[] = key.subkeys().map((d) => {
      const nameV = d.value('Name');
      let name = '';
      if (nameV) {
        const b = nameV.data();
        const z = b.indexOf(0);
        name = nameV.type === 1 ? str(d, 'Name') : new TextDecoder('utf-8').decode(z >= 0 ? b.subarray(0, z) : b);
      }
      return row(ctx, d, `${d.offset}`, {
        address: mac(d.name),
        name,
        cod: d.value('COD') ? `0x${(num(d, 'COD') || 0).toString(16).padStart(6, '0')}` : '',
        lastSeen: qwordTime(d, 'LastSeen'),
        lastConnected: qwordTime(d, 'LastConnected'),
        lastWrite: lastWrite(d),
      }, 'Name');
    });
    return table(
      'Bluetooth devices',
      [col('address', 'Address', true), col('name', 'Name'), col('cod', 'Class of device', true), col('lastSeen', 'Last seen (UTC)', true), col('lastConnected', 'Last connected (UTC)', true), col('lastWrite', 'Key last write (UTC)', true)],
      rows,
      [`Control set: ${ccs}.`],
      path,
    );
  },
};

const DEVICE_CLASSES: Record<string, string> = {
  '{53f56307-b6bf-11d0-94f2-00a0c91efb8b}': 'Disk',
  '{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}': 'Volume',
  '{53f5630a-b6bf-11d0-94f2-00a0c91efb8b}': 'Partition',
  '{53f56308-b6bf-11d0-94f2-00a0c91efb8b}': 'CD-ROM',
  '{6ac27878-a6fa-4155-ba85-f98f491d4f33}': 'Portable device (WPD)',
  '{f33fdc04-d1ac-4e8e-9a30-19bbd4b108ae}': 'Portable device (WPD)',
  '{a5dcbf10-6530-11d2-901f-00c04fb951ed}': 'USB device',
  '{10497b1b-ba51-44e5-8318-a65c837b6661}': 'Volume snapshot / ReadyBoost',
  '{7fccc86c-228a-40ad-8a58-f590af7bfdce}': 'Volume (VolMgr)',
  '{4d36e967-e325-11ce-bfc1-08002be10318}': 'Disk drive',
  '{0850302a-b344-4fda-9be9-90576b8d46f0}': 'Bluetooth radio',
  '{e6f07b5f-ee97-4a90-b076-33f57bf4eaa7}': 'Bluetooth device',
};

const deviceClasses: BookmarkDef = {
  id: 'system.deviceclasses',
  group: S,
  section: 'Devices',
  label: 'Device classes',
  description: 'Device interfaces for disks, volumes, portable devices and USB devices (Control\\DeviceClasses).',
  run(ctx) {
    const { ccs, path, key } = ccsKey(ctx, 'Control\\DeviceClasses');
    if (!key) return notFound('Device classes', path);
    const rows: Row[] = [];
    for (const cls of key.subkeys()) {
      const label = DEVICE_CLASSES[cls.name.toLowerCase()];
      if (!label) continue;
      for (const dev of cls.subkeys()) {
        const decoded = dev.name.replace(/^##\?#/, '').replace(/#\{[0-9a-f-]+\}$/i, '').replace(/#/g, '\\');
        rows.push(row(ctx, dev, `${dev.offset}`, { kind: label, device: decoded, instance: str(dev, 'DeviceInstance'), lastWrite: lastWrite(dev) }));
      }
    }
    rows.sort((a, b) => b.cells.lastWrite.localeCompare(a.cells.lastWrite));
    return table(
      'Device classes',
      [col('kind', 'Interface class'), col('device', 'Device', true), col('instance', 'Device instance', true), col('lastWrite', 'Key last write (UTC)', true)],
      rows,
      [`Control set: ${ccs}. Only storage, portable, USB and Bluetooth interface classes are listed; every class is in the tree. For disk and volume interfaces, the key last write is the first time the device was connected during the most recent boot session, not the first time ever (Windows Registry Forensics, ch. 3, citing Rob Lee's tests).`],
      path,
    );
  },
};

export interface Setting { key: string; value: string; label: string; meaning(n: number | undefined, s: string): string; warn?(n: number | undefined, s: string): boolean }

export function settingsTable(ctx: BookmarkCtx, title: string, settings: Setting[], notes: string[]): ReturnType<typeof table> {
  const rows: Row[] = [];
  for (const s of settings) {
    const k = ctx.hive.get(s.key);
    if (!k?.value(s.value)) continue;
    const v = k.value(s.value)!;
    const n = num(k, s.value);
    const sv = v.type === 7 ? regMultiString(v.data()).join(', ') : decodeValue(v.type, v.data()).display;
    const r = row(ctx, k, `${k.offset}:${s.value}`, { setting: s.label, value: sv, meaning: s.meaning(n, sv), key: `${s.key}\\${s.value}` }, s.value);
    if (s.warn?.(n, sv)) r.tone = 'warn';
    rows.push(r);
  }
  return table(title, [col('setting', 'Setting'), col('value', 'Value', true), col('meaning', 'Meaning'), col('key', 'Key', true)], rows, notes);
}

const remoteAccess: BookmarkDef = {
  id: 'system.remoteaccess',
  group: S,
  section: 'Security settings',
  label: 'RDP and remote access',
  description: 'Remote Desktop, NLA, Restricted Admin, WDigest, LSA protection and port forwarding settings.',
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const c = `${ccs}\\Control`;
    const t = settingsTable(ctx, 'RDP and remote access', [
      { key: `${c}\\Terminal Server`, value: 'fDenyTSConnections', label: 'Remote Desktop', meaning: (n) => (n === 0 ? 'Allowed' : n === 1 ? 'Not allowed' : ''), warn: (n) => n === 0 },
      { key: `${c}\\Terminal Server`, value: 'fSingleSessionPerUser', label: 'One session per user', meaning: (n) => (n === 0 ? 'No (several sessions allowed)' : 'Yes') },
      { key: `${c}\\Terminal Server\\WinStations\\RDP-Tcp`, value: 'UserAuthentication', label: 'Network Level Authentication', meaning: (n) => (n === 0 ? 'Not required' : 'Required'), warn: (n) => n === 0 },
      { key: `${c}\\Terminal Server\\WinStations\\RDP-Tcp`, value: 'PortNumber', label: 'RDP port', meaning: (n) => (n === 3389 ? 'Default' : 'Changed from 3389'), warn: (n) => n !== undefined && n !== 3389 },
      { key: `${c}\\Terminal Server\\WinStations\\RDP-Tcp`, value: 'SecurityLayer', label: 'RDP security layer', meaning: (n) => ['RDP', 'Negotiate', 'TLS'][n ?? -1] || '' },
      { key: `${c}\\Lsa`, value: 'DisableRestrictedAdmin', label: 'Restricted Admin mode', meaning: (n) => (n === 0 ? 'Enabled (pass-the-hash over RDP possible)' : 'Disabled'), warn: (n) => n === 0 },
      { key: `${c}\\Lsa`, value: 'RunAsPPL', label: 'LSA protection (RunAsPPL)', meaning: (n) => (n ? 'On' : 'Off') },
      { key: `${c}\\Lsa`, value: 'LmCompatibilityLevel', label: 'LAN Manager auth level', meaning: (n) => (n === undefined ? '' : n < 3 ? 'Sends LM/NTLMv1' : 'NTLMv2 only'), warn: (n) => n !== undefined && n < 3 },
      { key: `${c}\\Lsa`, value: 'NoLMHash', label: 'Store LM hashes', meaning: (n) => (n ? 'No' : 'Yes'), warn: (n) => n === 0 },
      { key: `${c}\\SecurityProviders\\WDigest`, value: 'UseLogonCredential', label: 'WDigest plain-text credentials', meaning: (n) => (n ? 'Kept in memory' : 'Not kept'), warn: (n) => !!n },
      { key: `${c}\\Remote Assistance`, value: 'fAllowToGetHelp', label: 'Remote Assistance', meaning: (n) => (n ? 'Allowed' : 'Not allowed') },
    ], [`Control set: ${ccs}. Highlighted rows weaken security or are often changed by attackers.`]);
    for (const dir of ['v4tov4', 'v4tov6', 'v6tov4', 'v6tov6']) {
      const pk = ctx.hive.get(`${ccs}\\Services\\PortProxy\\${dir}\\tcp`);
      if (!pk) continue;
      for (const v of pk.values()) {
        const r = row(ctx, pk, `${pk.offset}:${v.name}`, { setting: `Port forwarding (${dir})`, value: `${v.name} → ${str(pk, v.name)}`, meaning: 'Listen address/port forwarded to target', key: pk.path }, v.name);
        r.tone = 'warn';
        t.rows.push(r);
      }
    }
    return t;
  },
};

function lastAccess(n: number | undefined): string {
  if (n === undefined) return '';
  const disabled = n & 1 ? 'Disabled' : 'Enabled';
  if (n & 0x80000000) return `${disabled} (${n & 2 ? 'system managed' : 'user managed'})`;
  return disabled;
}

const fileSystem: BookmarkDef = {
  id: 'system.filesystem',
  group: S,
  section: 'Security settings',
  label: 'File system settings',
  description: 'Last-access updates, 8.3 names, compression, encryption, TRIM, page file clearing and prefetch.',
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const fs = `${ccs}\\Control\\FileSystem`;
    const mm = `${ccs}\\Control\\Session Manager\\Memory Management`;
    const on = (n: number | undefined) => (n ? 'Yes' : 'No');
    return settingsTable(ctx, 'File system settings', [
      { key: fs, value: 'NtfsDisableLastAccessUpdate', label: 'NTFS last-access time updates', meaning: (n) => lastAccess(n) },
      { key: fs, value: 'NtfsDisable8dot3NameCreation', label: '8.3 short names disabled', meaning: (n) => ['No', 'Yes', 'Per volume', 'Yes except system volume'][n ?? -1] || '' },
      { key: fs, value: 'NtfsDisableCompression', label: 'NTFS compression disabled', meaning: on },
      { key: fs, value: 'NtfsDisableEncryption', label: 'EFS encryption disabled', meaning: on },
      { key: fs, value: 'NtfsEncryptPagingFile', label: 'Page file encrypted', meaning: on },
      { key: fs, value: 'DisableDeleteNotification', label: 'TRIM disabled', meaning: (n) => (n ? 'Yes (deleted data may stay on SSD)' : 'No (TRIM on: deleted data on SSD is usually gone)') },
      { key: mm, value: 'ClearPageFileAtShutdown', label: 'Clear page file at shutdown', meaning: on },
      { key: mm, value: 'PagingFiles', label: 'Page files', meaning: () => '' },
      { key: mm, value: 'ExistingPageFiles', label: 'Existing page files', meaning: () => '' },
      { key: `${mm}\\PrefetchParameters`, value: 'EnablePrefetcher', label: 'Prefetch', meaning: (n) => ['Disabled', 'Applications only', 'Boot only', 'Applications and boot'][n ?? -1] || '', warn: (n) => n === 0 },
      { key: `${mm}\\PrefetchParameters`, value: 'EnableSuperfetch', label: 'Superfetch', meaning: (n) => ['Disabled', 'Applications only', 'Boot only', 'Applications and boot'][n ?? -1] || '' },
      { key: `${ccs}\\Control\\Session Manager\\Power`, value: 'HiberbootEnabled', label: 'Fast startup (hybrid shutdown)', meaning: on },
    ], [`Control set: ${ccs}. These settings change which artifacts exist (prefetch, last-access times, page file, deleted data on SSDs).`]);
  },
};

const vss: BookmarkDef = {
  id: 'system.vss',
  group: S,
  section: 'Security settings',
  label: 'Volume Shadow Copy settings',
  description: 'What VSS and backup are told to skip, and whether the VSS service is disabled.',
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const rows: Row[] = [];
    for (const list of ['FilesNotToSnapshot', 'FilesNotToBackup', 'KeysNotToRestore']) {
      const k = ctx.hive.get(`${ccs}\\Control\\BackupRestore\\${list}`);
      if (!k) continue;
      for (const v of k.values()) {
        const entries = v.type === 7 ? regMultiString(v.data()) : [decodeValue(v.type, v.data()).display];
        rows.push(row(ctx, k, `${k.offset}:${v.name}`, { list, name: v.name, entries: entries.join(' | '), lastWrite: lastWrite(k) }, v.name));
      }
    }
    const svc = ctx.hive.get(`${ccs}\\Services\\VSS`);
    const start = num(svc, 'Start');
    if (svc && start !== undefined) {
      const r = row(ctx, svc, 'vss-start', { list: 'VSS service', name: 'Start', entries: START[start] || String(start), lastWrite: lastWrite(svc) }, 'Start');
      if (start === 4) r.tone = 'warn';
      rows.push(r);
    }
    return table(
      'Volume Shadow Copy settings',
      [col('list', 'List'), col('name', 'Name'), col('entries', 'Entries', true), col('lastWrite', 'Key last write (UTC)', true)],
      rows,
      [`Control set: ${ccs}. A disabled VSS service or unusual FilesNotToSnapshot entries can hide data from shadow copies.`],
    );
  },
};

export const SYSTEM_BOOKMARKS_2: BookmarkDef[] = [
  shimcache, bam, services, shutdown, controlSetsBm, sourceOs, setupInfo, adapters, ipv6, shares, bluetooth, deviceClasses, remoteAccess, fileSystem, vss,
];
