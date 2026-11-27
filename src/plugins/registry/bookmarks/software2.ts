/** SOFTWARE hive bookmarks added from the Kroll batch review (Tier A), plus helpers shared with NTUSER. */
import type { Row } from '../../../core/plugin';
import { hex, utf16 } from '../../../core/bytes';
import { filetimeFromBytes, filetimeToString } from '../../../core/time';
import type { RegKey } from '../hive';
import { decodeValue, regMultiString } from '../values';
import {
  col, lastWrite, notFound, num, qwordTime, row, splitTime, str, systemTime, table, textDateTz, u16, u32, utf16Strings, yesNo,
  type BookmarkCtx, type BookmarkDef,
} from './util';

const SW = 'SOFTWARE';
const CV = 'Microsoft\\Windows\\CurrentVersion';
const NT = 'Microsoft\\Windows NT\\CurrentVersion';

// ---------- Scheduled tasks ----------

const TASK_STATE: Record<number, string> = { 0: 'Unknown', 1: 'Disabled', 2: 'Queued', 3: 'Ready', 4: 'Running' };

/** DynamicInfo: 4 bytes version, created FILETIME, last run FILETIME, state, last result, (Win10) last successful run. */
export function parseDynamicInfo(d: Uint8Array): { created: string; lastRun: string; lastSuccess: string; result: string; state: string } {
  const t = (o: number) => (d.length >= o + 8 ? filetimeToString(filetimeFromBytes(d, o)) : '');
  return {
    created: t(4),
    lastRun: t(12),
    lastSuccess: d.length >= 36 ? t(28) : '',
    result: d.length >= 28 ? `0x${u32(d, 24).toString(16).toUpperCase().padStart(8, '0')}` : '',
    state: d.length >= 24 ? TASK_STATE[u32(d, 20)] || String(u32(d, 20)) : '',
  };
}

/** Actions blob: version, author context, then action records (0x6666 = run a program). */
export function parseTaskActions(d: Uint8Array): string[] {
  const out: string[] = [];
  const s = (o: number): [string, number] | undefined => {
    const len = u32(d, o);
    if (o + 4 + len > d.length || len % 2) return undefined;
    return [utf16(d.subarray(o + 4, o + 4 + len)), o + 4 + len];
  };
  try {
    const version = u16(d, 0);
    let o = 2;
    if (version >= 2) {
      const ctxStr = s(o);
      if (!ctxStr) throw new Error('context');
      o = ctxStr[1];
    }
    while (o + 2 <= d.length) {
      const magic = u16(d, o);
      o += 2;
      const id = s(o);
      if (!id) break;
      o = id[1];
      if (magic === 0x6666) {
        const cmd = s(o); if (!cmd) break; o = cmd[1];
        const args = s(o); if (!args) break; o = args[1];
        const wd = s(o); if (!wd) break; o = wd[1];
        if (version >= 3) o += 2;
        out.push([cmd[0], args[0]].filter(Boolean).join(' ') + (wd[0] ? `  (in ${wd[0]})` : ''));
      } else if (magic === 0x7777) {
        // COM handler: CLSID (16 bytes) + data
        const clsid = d.subarray(o, o + 16);
        o += 16;
        const data = s(o); if (!data) break; o = data[1];
        out.push(`COM handler ${hex(clsid)}${data[0] ? ' ' + data[0] : ''}`);
      } else {
        out.push(`Action type 0x${magic.toString(16)}`);
        break;
      }
    }
  } catch {
    /* fall through to the strings fallback */
  }
  if (!out.length) return utf16Strings(d, 4).filter((x) => x !== 'Author' && x !== 'LocalSystem').slice(0, 4);
  return out;
}

const tasks: BookmarkDef = {
  id: 'software.tasks',
  group: SW,
  section: 'Persistence',
  label: 'Scheduled tasks',
  description: 'Tasks from the TaskCache with their actions, created and last run times, and whether they are hidden.',
  run(ctx) {
    const base = `${NT}\\Schedule\\TaskCache`;
    const tk = ctx.hive.get(`${base}\\Tasks`);
    if (!tk) return notFound('Scheduled tasks', `${base}\\Tasks`);
    // Tree: path -> key, by Id
    const treeById = new Map<string, RegKey>();
    const walk = (k: RegKey) => {
      const id = str(k, 'Id');
      if (id) treeById.set(id.toUpperCase(), k);
      for (const s of k.subkeys()) walk(s);
    };
    const tree = ctx.hive.get(`${base}\\Tree`);
    if (tree) walk(tree);
    // Newer Windows writes an SD value on every Tree entry; Vista/2008 never does.
    // A missing SD only means "hidden" in a hive where other entries have one.
    const writesSd = [...treeById.values()].some((k) => !!k.value('SD'));
    const rows: Row[] = [];
    for (const t of tk.subkeys()) {
      const dyn = t.value('DynamicInfo');
      const di = dyn ? parseDynamicInfo(dyn.data()) : { created: '', lastRun: '', lastSuccess: '', result: '', state: '' };
      const actions = t.value('Actions');
      const tr = treeById.get(t.name.toUpperCase());
      const hasSd = !!tr?.value('SD');
      const hidden = tr ? num(tr, 'Index') === 0 || (writesSd && !hasSd) : false;
      const r = row(ctx, t, `${t.offset}`, {
        path: str(t, 'Path') || (tr ? tr.path.slice(tr.path.toLowerCase().indexOf('\\tree') + 5) : ''),
        actions: actions ? parseTaskActions(actions.data()).join(' | ') : '',
        author: str(t, 'Author'),
        created: di.created,
        lastRun: di.lastRun,
        lastSuccess: di.lastSuccess,
        result: di.result,
        state: di.state,
        registered: str(t, 'Date'),
        inTree: tr ? (hidden ? 'Hidden' : 'Yes') : 'No',
        lastWrite: lastWrite(t),
        id: t.name,
      }, 'DynamicInfo');
      const regTz = textDateTz(r.cells.registered);
      if (regTz) r.cellTz = { registered: regTz };
      if (hidden || !tr) r.tone = 'warn';
      const desc = str(t, 'Description');
      if (desc) r.details = [['Description', desc]];
      rows.push(r);
    }
    rows.sort((a, b) => (b.cells.lastRun || b.cells.created).localeCompare(a.cells.lastRun || a.cells.created));
    return table(
      'Scheduled tasks',
      [
        col('path', 'Task'), col('actions', 'Action', true), col('author', 'Author'), col('created', 'Created (UTC)', true), col('lastRun', 'Last run (UTC)', true),
        col('lastSuccess', 'Last success (UTC)', true), col('result', 'Last result', true), col('state', 'State'), col('registered', 'Registration date'), col('inTree', 'In Tree'), col('id', 'Task ID', true),
      ],
      rows,
      [
        'Times come from DynamicInfo. "Hidden" means the Tree entry has Index 0, or has no security descriptor while other tasks in this hive do; either hides the task from Task Scheduler (a known attacker trick). Vista/2008 never stores a security descriptor, so only Index 0 counts there. "No" means the task has no Tree entry.',
        'The task XML files in C:\\Windows\\System32\\Tasks hold the full definition.',
      ],
      `${base}\\Tasks`,
    );
  },
};

// ---------- StartupApproved (shared with NTUSER) ----------

export function startupApprovedRows(ctx: BookmarkCtx, base: string, rows: Row[]): boolean {
  let found = false;
  for (const sub of ['Run', 'Run32', 'StartupFolder']) {
    const k = ctx.hive.get(`${base}\\Explorer\\StartupApproved\\${sub}`);
    if (!k) continue;
    found = true;
    for (const v of k.values()) {
      const d = v.data();
      const flag = d.length >= 4 ? u32(d, 0) : 0;
      const disabled = (flag & 1) === 1;
      const when = d.length >= 12 ? filetimeToString(filetimeFromBytes(d, 4)) : '';
      const r = row(ctx, k, `${k.offset}:${v.name}`, { list: sub, name: v.name, state: disabled ? 'Disabled' : 'Enabled', disabledAt: disabled ? when : '', flag: `0x${flag.toString(16).padStart(2, '0')}` }, v.name);
      if (disabled) r.tone = 'warn';
      rows.push(r);
    }
  }
  return found;
}

export const STARTUP_COLUMNS = [col('list', 'List'), col('name', 'Entry'), col('state', 'State'), col('disabledAt', 'Disabled at (UTC)', true), col('flag', 'Flag', true)];
const STARTUP_NOTE = 'Names match entries in the Run keys and Startup folder. An odd first byte means the user turned the entry off (e.g. in Task Manager); the time is when.';

const startupApproved: BookmarkDef = {
  id: 'software.startupapproved',
  group: SW,
  section: 'Persistence',
  label: 'Startup programs (enabled/disabled)',
  description: 'Whether each machine-wide startup entry is enabled, and when it was disabled.',
  run(ctx) {
    const rows: Row[] = [];
    if (!startupApprovedRows(ctx, CV, rows)) return notFound('Startup programs', `${CV}\\Explorer\\StartupApproved`);
    return table('Startup programs (machine)', STARTUP_COLUMNS, rows, [STARTUP_NOTE]);
  },
};

// ---------- Accounts ----------

const PROFILE_SIDS: Record<string, string> = { 'S-1-5-18': 'SYSTEM', 'S-1-5-19': 'LOCAL SERVICE', 'S-1-5-20': 'NETWORK SERVICE' };

const profiles: BookmarkDef = {
  id: 'software.profiles',
  group: SW,
  section: 'Accounts',
  label: 'User profiles',
  description: 'User profiles on this system (ProfileList): SID, profile folder and load / unload times.',
  run(ctx) {
    const path = `${NT}\\ProfileList`;
    const k = ctx.hive.get(path);
    if (!k) return notFound('User profiles', path);
    const rows: Row[] = k.subkeys().map((p) => {
      const r = row(ctx, p, `${p.offset}`, {
        sid: p.name,
        account: PROFILE_SIDS[p.name] || (/-500$/.test(p.name) ? 'Built-in Administrator' : ''),
        path: str(p, 'ProfileImagePath'),
        loaded: splitTime(p, 'LocalProfileLoadTimeLow', 'LocalProfileLoadTimeHigh') || splitTime(p, 'ProfileLoadTimeLow', 'ProfileLoadTimeHigh'),
        unloaded: splitTime(p, 'LocalProfileUnloadTimeLow', 'LocalProfileUnloadTimeHigh'),
        state: p.value('State') ? `0x${(num(p, 'State') || 0).toString(16)}` : '',
        lastWrite: lastWrite(p),
      }, 'ProfileImagePath');
      if (/\.bak$/i.test(p.name)) r.tone = 'warn';
      return r;
    });
    return table(
      'User profiles',
      [col('sid', 'SID', true), col('account', 'Well-known account'), col('path', 'Profile path', true), col('loaded', 'Last loaded (UTC)', true), col('unloaded', 'Last unloaded (UTC)', true), col('state', 'State', true), col('lastWrite', 'Key last write (UTC)', true)],
      rows,
      ['A SID ending in ".bak" is a profile Windows could not load and recreated (highlighted). Domain SIDs are resolved in SAM or on the domain controller.'],
      path,
    );
  },
};

const logon: BookmarkDef = {
  id: 'software.logon',
  group: SW,
  section: 'Accounts',
  label: 'Last logged-on user',
  description: 'The last user shown at the logon screen, auto-logon settings and the Winlogon shell.',
  run(ctx) {
    const rows: Row[] = [];
    const ui = ctx.hive.get(`${CV}\\Authentication\\LogonUI`);
    for (const [n, label] of [['LastLoggedOnUser', 'Last logged-on user'], ['LastLoggedOnSAMUser', 'Last logged-on SAM user'], ['LastLoggedOnDisplayName', 'Display name'], ['LastLoggedOnUserSID', 'User SID'], ['SelectedUserSID', 'Selected user SID']]) {
      if (ui?.value(n)) rows.push(row(ctx, ui, n, { property: label, value: str(ui, n), key: ui.path }, n));
    }
    const wl = ctx.hive.get(`${NT}\\Winlogon`);
    if (wl) {
      for (const [n, label] of [['DefaultUserName', 'Default user name'], ['DefaultDomainName', 'Default domain'], ['AltDefaultUserName', 'Alt. default user name'], ['AutoAdminLogon', 'Auto logon'], ['Shell', 'Shell'], ['Userinit', 'Userinit'], ['LastUsedUsername', 'Last used user name']]) {
        if (!wl.value(n)) continue;
        const v = str(wl, n);
        const r = row(ctx, wl, n, { property: label, value: n === 'AutoAdminLogon' ? `${v} (${v === '1' ? 'on' : 'off'})` : v, key: wl.path }, n);
        if ((n === 'Shell' && !/^explorer\.exe,?$/i.test(v.trim())) || (n === 'Userinit' && !/^C:\\Windows\\system32\\userinit\.exe,?$/i.test(v.trim())) || (n === 'AutoAdminLogon' && v === '1')) r.tone = 'warn';
        rows.push(r);
      }
      const pw = wl.value('DefaultPassword');
      if (pw) {
        const r = row(ctx, wl, 'DefaultPassword', { property: 'Stored auto-logon password', value: `Present (${str(wl, 'DefaultPassword').length} characters, open the value to see it)`, key: wl.path }, 'DefaultPassword');
        r.tone = 'warn';
        rows.push(r);
      }
    }
    if (!rows.length) return notFound('Last logged-on user', `${CV}\\Authentication\\LogonUI`);
    return table('Last logged-on user', [col('property', 'Property'), col('value', 'Value', true), col('key', 'Key', true)], rows, ['A Shell or Userinit other than the Windows default is highlighted, as is a stored auto-logon password.']);
  },
};

// ---------- Network ----------

const NAME_TYPES: Record<number, string> = { 0x06: 'Wired', 0x47: 'Wireless', 0x17: 'Mobile broadband', 0xf3: 'Mobile broadband', 0x53: 'VPN', 0x1a: 'Wired (other)' };
const CATEGORY: Record<number, string> = { 0: 'Public', 1: 'Private', 2: 'Domain' };

const networkList: BookmarkDef = {
  id: 'software.networklist',
  group: SW,
  section: 'Network',
  label: 'Network history',
  description: 'Networks this computer connected to, with first and last connected dates and the gateway MAC.',
  run(ctx) {
    const base = `${NT}\\NetworkList`;
    const prof = ctx.hive.get(`${base}\\Profiles`);
    if (!prof) return notFound('Network history', `${base}\\Profiles`);
    const sigs = new Map<string, RegKey>();
    for (const kind of ['Managed', 'Unmanaged']) {
      for (const s of ctx.hive.get(`${base}\\Signatures\\${kind}`)?.subkeys() || []) {
        const g = str(s, 'ProfileGuid').toUpperCase();
        if (g) sigs.set(g, s);
      }
    }
    const rows: Row[] = prof.subkeys().map((p) => {
      const sig = sigs.get(p.name.toUpperCase());
      const gw = sig?.value('DefaultGatewayMac')?.data();
      const created = p.value('DateCreated')?.data();
      const last = p.value('DateLastConnected')?.data();
      const nt = num(p, 'NameType');
      const cat = num(p, 'Category');
      return row(ctx, p, `${p.offset}`, {
        name: str(p, 'ProfileName'),
        description: str(p, 'Description'),
        type: nt === undefined ? '' : NAME_TYPES[nt] || `0x${nt.toString(16)}`,
        category: cat === undefined ? '' : CATEGORY[cat] || String(cat),
        managed: yesNo(num(p, 'Managed')),
        firstConnected: created ? systemTime(created) : '',
        lastConnected: last ? systemTime(last) : '',
        gateway: gw && gw.length ? Array.from(gw, (b) => b.toString(16).padStart(2, '0').toUpperCase()).join(':') : '',
        dns: str(sig, 'DnsSuffix'),
        guid: p.name,
      }, 'DateLastConnected');
    });
    rows.sort((a, b) => b.cells.lastConnected.localeCompare(a.cells.lastConnected));
    return table(
      'Network history',
      [
        col('name', 'Network'), col('description', 'Description'), col('type', 'Type'), col('category', 'Category'), col('managed', 'Managed'),
        col('firstConnected', 'First connected (local)', true), col('lastConnected', 'Last connected (local)', true), col('gateway', 'Gateway MAC', true), col('dns', 'DNS suffix'), col('guid', 'Profile', true),
      ],
      rows,
      ['These dates are SYSTEMTIME values in the computer\'s local time, not UTC. Use the Time zone bookmark in SYSTEM to convert.', 'The gateway MAC can be looked up to identify the router or Wi-Fi access point.'],
      `${base}\\Profiles`,
    );
  },
};

// ---------- Installed software ----------

const appPaths: BookmarkDef = {
  id: 'software.apppaths',
  group: SW,
  section: 'Installed software',
  label: 'App Paths',
  description: 'Executable names Windows can start without a full path, and where they point.',
  run(ctx) {
    const rows: Row[] = [];
    for (const [p, view] of [[`${CV}\\App Paths`, 'Native'], [`WOW6432Node\\${CV}\\App Paths`, '32-bit']]) {
      for (const a of ctx.hive.get(p)?.subkeys() || []) {
        rows.push(row(ctx, a, `${a.offset}`, { name: a.name, path: str(a, ''), extra: str(a, 'Path'), view, lastWrite: lastWrite(a) }, ''));
      }
    }
    if (!rows.length) return notFound('App Paths', `${CV}\\App Paths`);
    return table('App Paths', [col('name', 'Executable'), col('path', 'Points to', true), col('extra', 'Path value', true), col('view', 'View'), col('lastWrite', 'Key last write (UTC)', true)], rows, ['An entry pointing somewhere unexpected can hijack a program name typed in Run.']);
  },
};

const msi: BookmarkDef = {
  id: 'software.msi',
  group: SW,
  section: 'Installed software',
  label: 'MSI products',
  description: 'Products installed by Windows Installer, per user SID, with install source and cached package.',
  run(ctx) {
    const base = `${CV}\\Installer\\UserData`;
    const ud = ctx.hive.get(base);
    if (!ud) return notFound('MSI products', base);
    const rows: Row[] = [];
    for (const sid of ud.subkeys()) {
      for (const p of sid.subkey('Products')?.subkeys() || []) {
        const ip = p.subkey('InstallProperties');
        if (!ip) continue;
        const d = str(ip, 'InstallDate');
        rows.push(
          row(ctx, ip, `${ip.offset}`, {
            name: str(ip, 'DisplayName'),
            version: str(ip, 'DisplayVersion'),
            publisher: str(ip, 'Publisher'),
            installDate: /^\d{8}$/.test(d) ? `${d.slice(0, 4)}-${d.slice(4, 6)}-${d.slice(6)}` : d,
            source: str(ip, 'InstallSource'),
            pkg: str(ip, 'LocalPackage'),
            sid: sid.name,
            lastWrite: lastWrite(ip),
          }),
        );
      }
    }
    rows.sort((a, b) => a.cells.name.localeCompare(b.cells.name));
    return table(
      'MSI products',
      [col('name', 'Product'), col('version', 'Version'), col('publisher', 'Publisher'), col('installDate', 'Install date (no time zone)'), col('source', 'Install source', true), col('pkg', 'Cached package', true), col('sid', 'Installed for', true), col('lastWrite', 'Key last write (UTC)', true)],
      rows,
      ['Install source shows where the installer was run from (e.g. a Downloads folder or USB drive).'],
      base,
    );
  },
};

// ---------- Security ----------

const defender: BookmarkDef = {
  id: 'software.defender',
  group: SW,
  section: 'Security settings',
  label: 'Windows Defender',
  description: 'Defender on/off settings, exclusions and cloud reporting, from local settings and Group Policy.',
  run(ctx) {
    const rows: Row[] = [];
    const sources: [string, string][] = [['Microsoft\\Windows Defender', 'Local'], ['Policies\\Microsoft\\Windows Defender', 'Policy']];
    const off = new Set(['DisableAntiSpyware', 'DisableAntiVirus', 'DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableOnAccessProtection', 'DisableScanOnRealtimeEnable', 'DisableIOAVProtection']);
    for (const [base, src] of sources) {
      const root = ctx.hive.get(base);
      if (!root) continue;
      const visit = (k: RegKey, depth: number) => {
        const rel = k.path.slice(root.path.length).replace(/^\\/, '') || '(root)';
        const isExcl = /^Exclusions\\/i.test(rel);
        for (const v of k.values()) {
          const val = decodeValue(v.type, v.data()).display;
          let interesting = isExcl || off.has(v.name) || /^(Spynet|SubmitSamplesConsent|SpynetReporting|TamperProtection|PUAProtection|ServiceStartStates|ProductStatus|DisableLocalAdminMerge)$/i.test(v.name);
          if (!interesting && depth <= 1 && /^(Features|Real-Time Protection|Spynet|Exclusions)$/i.test(k.name)) interesting = true;
          if (!interesting) continue;
          const r = row(ctx, k, `${k.offset}:${v.name}`, { source: src, area: rel, setting: v.name, value: val, lastWrite: lastWrite(k) }, v.name);
          if (isExcl || (off.has(v.name) && num(k, v.name) === 1) || (v.name === 'TamperProtection' && num(k, v.name) === 4)) r.tone = 'warn';
          rows.push(r);
        }
        if (depth < 3) for (const s of k.subkeys()) visit(s, depth + 1);
      };
      visit(root, 0);
    }
    if (!rows.length) return notFound('Windows Defender', 'Microsoft\\Windows Defender');
    return table(
      'Windows Defender',
      [col('source', 'Source'), col('area', 'Area'), col('setting', 'Setting'), col('value', 'Value', true), col('lastWrite', 'Key last write (UTC)', true)],
      rows,
      ['Exclusions (value names are the excluded paths, extensions or processes) and switched-off protections are highlighted. TamperProtection 5 = on, 4 = off.'],
    );
  },
};

const ifeo: BookmarkDef = {
  id: 'software.ifeo',
  group: SW,
  section: 'Persistence',
  label: 'IFEO and SilentProcessExit',
  description: 'Image File Execution Options debuggers, global flags and SilentProcessExit monitors (hijack persistence).',
  run(ctx) {
    const rows: Row[] = [];
    for (const base of [NT, `WOW6432Node\\${NT}`]) {
      for (const e of ctx.hive.get(`${base}\\Image File Execution Options`)?.subkeys() || []) {
        for (const n of ['Debugger', 'GlobalFlag', 'VerifierDlls']) {
          const v = e.value(n);
          if (!v) continue;
          const val = n === 'GlobalFlag' ? `0x${(num(e, n) || 0).toString(16)}${(num(e, n) || 0) & 0x200 ? ' (monitor silent exit)' : ''}` : str(e, n);
          const r = row(ctx, e, `${e.offset}:${n}`, { program: e.name, kind: 'IFEO', setting: n, value: val, lastWrite: lastWrite(e) }, n);
          if (n === 'Debugger' || n === 'VerifierDlls' || ((num(e, n) || 0) & 0x200)) r.tone = 'warn';
          rows.push(r);
        }
      }
      for (const e of ctx.hive.get(`${base}\\SilentProcessExit`)?.subkeys() || []) {
        for (const v of e.values()) {
          const r = row(ctx, e, `${e.offset}:${v.name}`, { program: e.name, kind: 'SilentProcessExit', setting: v.name, value: decodeValue(v.type, v.data()).display, lastWrite: lastWrite(e) }, v.name);
          if (v.name === 'MonitorProcess') r.tone = 'warn';
          rows.push(r);
        }
      }
    }
    return table(
      'IFEO and SilentProcessExit',
      [col('program', 'Program'), col('kind', 'Key'), col('setting', 'Setting'), col('value', 'Value', true), col('lastWrite', 'Key last write (UTC)', true)],
      rows,
      [rows.length ? 'Only entries with a Debugger, GlobalFlag or VerifierDlls are listed. A Debugger runs instead of the program; MonitorProcess runs when it exits.' : 'No IFEO debuggers, global flags or SilentProcessExit monitors found.'],
    );
  },
};

// ---------- Microphone / webcam (shared with NTUSER) ----------

export function consentRows(ctx: BookmarkCtx, base: string, rows: Row[]): boolean {
  const cs = ctx.hive.get(`${base}\\CapabilityAccessManager\\ConsentStore`);
  if (!cs) return false;
  const add = (cap: string, app: RegKey, packaged: boolean) => {
    const start = qwordTime(app, 'LastUsedTimeStart');
    const stop = qwordTime(app, 'LastUsedTimeStop');
    rows.push(row(ctx, app, `${app.offset}`, {
      capability: cap,
      app: packaged ? app.name : app.name.replace(/#/g, '\\'),
      access: str(app, 'Value'),
      start,
      stop,
      lastWrite: lastWrite(app),
    }, 'LastUsedTimeStart'));
  };
  for (const cap of cs.subkeys()) {
    for (const app of cap.subkeys()) {
      if (app.name === 'NonPackaged') for (const np of app.subkeys()) add(cap.name, np, false);
      else add(cap.name, app, true);
    }
  }
  return true;
}

export const CONSENT_COLUMNS = [col('capability', 'Capability'), col('app', 'App', true), col('access', 'Access'), col('start', 'Last used start (UTC)', true), col('stop', 'Last used stop (UTC)', true), col('lastWrite', 'Key last write (UTC)', true)];
export const CONSENT_NOTE = 'Capabilities include webcam, microphone, location and more. Non-packaged apps are shown with their full path; a stop time of empty with a start time can mean the app was still using the device.';

const consent: BookmarkDef = {
  id: 'software.consent',
  group: SW,
  section: 'Execution',
  label: 'Microphone, webcam and location use',
  description: 'Apps that used the microphone, webcam, location and other capabilities, with last used times.',
  run(ctx) {
    const rows: Row[] = [];
    if (!consentRows(ctx, CV, rows)) return notFound('Capability use', `${CV}\\CapabilityAccessManager\\ConsentStore`);
    rows.sort((a, b) => b.cells.start.localeCompare(a.cells.start));
    return table('Microphone, webcam and location use (machine)', CONSENT_COLUMNS, rows, [CONSENT_NOTE, 'Per-user use is in each NTUSER.DAT.']);
  },
};

// ---------- Devices ----------

const volumes: BookmarkDef = {
  id: 'software.volumes',
  group: SW,
  section: 'Devices',
  label: 'Volume labels and portable devices',
  description: 'Volume labels seen per drive letter (VolumeInfoCache) and portable device names (WPD).',
  run(ctx) {
    const rows: Row[] = [];
    for (const v of ctx.hive.get('Microsoft\\Windows Search\\VolumeInfoCache')?.subkeys() || []) {
      rows.push(row(ctx, v, `${v.offset}`, { source: 'VolumeInfoCache', name: v.name, label: str(v, 'VolumeLabel'), detail: v.value('DriveType') ? `Drive type ${num(v, 'DriveType')}` : '', lastWrite: lastWrite(v) }, 'VolumeLabel'));
    }
    for (const d of ctx.hive.get('Microsoft\\Windows Portable Devices\\Devices')?.subkeys() || []) {
      const serial = /#([^#]+)#\{/.exec(d.name)?.[1] || '';
      rows.push(row(ctx, d, `${d.offset}`, { source: 'Portable Devices', name: d.name, label: str(d, 'FriendlyName'), detail: serial ? `Serial / id ${serial}` : '', lastWrite: lastWrite(d) }, 'FriendlyName'));
    }
    if (!rows.length) return notFound('Volume labels and portable devices', 'Microsoft\\Windows Search\\VolumeInfoCache');
    return table(
      'Volume labels and portable devices',
      [col('source', 'Source'), col('name', 'Drive / device', true), col('label', 'Label / name'), col('detail', 'Detail', true), col('lastWrite', 'Key last write (UTC)', true)],
      rows,
      ['Portable device names (e.g. a USB stick\'s label "E:\\ KINGSTON") link a serial to a drive letter. Match serials with the USBSTOR bookmark in SYSTEM.'],
    );
  },
};

const syncRoots: BookmarkDef = {
  id: 'software.syncroots',
  group: SW,
  section: 'Files and folders',
  label: 'Cloud sync folders',
  description: 'OneDrive, Dropbox, Google Drive and other cloud sync roots, by account and local folder.',
  run(ctx) {
    const base = `${CV}\\Explorer\\SyncRootManager`;
    const k = ctx.hive.get(base);
    if (!k) return notFound('Cloud sync folders', base);
    const rows: Row[] = [];
    for (const r of k.subkeys()) {
      const parts = r.name.split('!');
      const usr = r.subkey('UserSyncRoots');
      const folders = usr ? usr.values().map((v) => ({ sid: v.name, path: str(usr, v.name) })) : [{ sid: parts[1] || '', path: '' }];
      for (const f of folders) {
        rows.push(row(ctx, usr || r, `${r.offset}:${f.sid}`, { provider: parts[0] || r.name, sid: f.sid, account: parts.slice(2).join('!'), folder: f.path, name: str(r, 'DisplayNameResource'), lastWrite: lastWrite(r) }, usr ? f.sid : undefined));
      }
    }
    return table(
      'Cloud sync folders',
      [col('provider', 'Provider'), col('account', 'Account'), col('folder', 'Local folder', true), col('sid', 'User SID', true), col('name', 'Display name'), col('lastWrite', 'Key last write (UTC)', true)],
      rows,
      ['The key name holds provider!SID!account. Personal OneDrive accounts show as "Personal", business ones as "Business1" with a tenant id.'],
      base,
    );
  },
};

const IMPORTANT_LOGS = /^(Security|System|Application|Windows PowerShell|Microsoft-Windows-PowerShell\/Operational|Microsoft-Windows-Sysmon\/Operational|Microsoft-Windows-TaskScheduler\/Operational|Microsoft-Windows-TerminalServices-.*|Microsoft-Windows-Windows Defender\/Operational|Microsoft-Windows-WMI-Activity\/Operational|Microsoft-Windows-Bits-Client\/Operational)$/i;

const evtChannels: BookmarkDef = {
  id: 'software.evtchannels',
  group: SW,
  section: 'Security settings',
  label: 'Event log channels',
  description: 'Which event logs are enabled or disabled; key logs that are disabled are highlighted.',
  run(ctx) {
    const base = `${CV}\\WINEVT\\Channels`;
    const k = ctx.hive.get(base);
    if (!k) return notFound('Event log channels', base);
    const rows: Row[] = k.subkeys().map((c) => {
      const en = num(c, 'Enabled');
      const important = IMPORTANT_LOGS.test(c.name);
      const r = row(ctx, c, `${c.offset}`, { channel: c.name, enabled: en === undefined ? '(not set)' : en ? 'Enabled' : 'Disabled', important: important ? 'Yes' : '', publisher: str(c, 'OwningPublisher'), lastWrite: lastWrite(c) }, 'Enabled');
      if (important && en === 0) r.tone = 'warn';
      return r;
    });
    rows.sort((a, b) => (b.cells.important ? 1 : 0) - (a.cells.important ? 1 : 0) || a.cells.channel.localeCompare(b.cells.channel));
    return table(
      'Event log channels',
      [col('channel', 'Channel'), col('enabled', 'State'), col('important', 'Key log'), col('publisher', 'Owning publisher', true), col('lastWrite', 'Key last write (UTC)', true)],
      rows,
      ['Key logs for investigations are listed first. A disabled key log is highlighted; the key last-write time may show when it was changed.'],
      base,
    );
  },
};

const shellAndPs: BookmarkDef = {
  id: 'software.shellopen',
  group: SW,
  section: 'Security settings',
  label: 'Exefile handler and PowerShell',
  description: 'How .exe files are opened (hijack check), PowerShell versions and execution policy.',
  run(ctx) {
    const rows: Row[] = [];
    const add = (path: string, value: string, label: string, warn?: (s: string) => boolean) => {
      const k = ctx.hive.get(path);
      if (!k?.value(value)) return;
      const v = k.value(value)!;
      const s = v.type === 7 ? regMultiString(v.data()).join(', ') : str(k, value);
      const r = row(ctx, k, `${k.offset}:${value}`, { setting: label, value: s, key: `${path}\\${value || '(default)'}` }, value);
      if (warn?.(s)) r.tone = 'warn';
      rows.push(r);
    };
    const normal = (s: string) => !/^"%1"\s*%\*$/.test(s.trim());
    add('Classes\\exefile\\shell\\open\\command', '', 'exefile open command', normal);
    add('Classes\\exefile\\shell\\runas\\command', '', 'exefile runas command', normal);
    add('Classes\\.exe', '', '.exe file class', (s) => s.toLowerCase() !== 'exefile');
    add('Microsoft\\PowerShell\\1\\PowerShellEngine', 'PowerShellVersion', 'PowerShell 1/2 engine version');
    add('Microsoft\\PowerShell\\3\\PowerShellEngine', 'PowerShellVersion', 'PowerShell 3+ engine version');
    add('Microsoft\\PowerShell\\3\\PowerShellEngine', 'PSCompatibleVersion', 'Compatible versions');
    add('Microsoft\\PowerShell\\1\\ShellIds\\Microsoft.PowerShell', 'ExecutionPolicy', 'Execution policy (machine)', (s) => /bypass|unrestricted/i.test(s));
    add('Policies\\Microsoft\\Windows\\PowerShell', 'ExecutionPolicy', 'Execution policy (Group Policy)', (s) => /bypass|unrestricted/i.test(s));
    add('Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging', 'EnableScriptBlockLogging', 'Script block logging');
    add('Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging', 'EnableModuleLogging', 'Module logging');
    add('Policies\\Microsoft\\Windows\\PowerShell\\Transcription', 'EnableTranscripting', 'Transcription');
    add('Policies\\Microsoft\\Windows\\PowerShell\\Transcription', 'OutputDirectory', 'Transcript folder');
    if (!rows.length) return notFound('Exefile handler and PowerShell', 'Classes\\exefile\\shell\\open\\command');
    return table('Exefile handler and PowerShell', [col('setting', 'Setting'), col('value', 'Value', true), col('key', 'Key', true)], rows, ['The exefile open command should be "%1" %*. Anything else runs another program first (highlighted).']);
  },
};

export const SOFTWARE_BOOKMARKS_2: BookmarkDef[] = [
  tasks, startupApproved, ifeo, profiles, logon, networkList, appPaths, msi, defender, consent, volumes, syncRoots, evtChannels, shellAndPs,
];
