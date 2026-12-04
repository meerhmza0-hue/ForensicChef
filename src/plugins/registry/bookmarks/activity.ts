/**
 * Batch B from the Windows Registry Forensics (Carvey, 2nd ed.) review:
 * user activity (NTUSER) and SOFTWARE extras. Read only, shown as stored.
 */
import type { Row, TimeZoneTag } from '../../../core/plugin';
import { utf16z } from '../../../core/bytes';
import { filetimeFromBytes, filetimeToString } from '../../../core/time';
import type { RegKey } from '../hive';
import { decodeValue } from '../values';
import { col, lastWrite, notFound, num, row, str, table, type BookmarkCtx, type BookmarkDef } from './util';

const CV = 'Software\\Microsoft\\Windows\\CurrentVersion';

/** Bytes as Latin-1 text, stopping at the first NUL. */
function ascii(d: Uint8Array): string {
  let s = '';
  for (const b of d) {
    if (b === 0) break;
    s += String.fromCharCode(b);
  }
  return s;
}

/**
 * Time zone of a PDF date string ("D:YYYYMMDDHHmmSS" + "Z", "+HH'mm'" or nothing),
 * read only from the text. Nothing is converted.
 */
export function pdfDateTz(s: string): TimeZoneTag | undefined {
  const t = s.trim();
  if (!/^D:\d{4}/.test(t)) return t ? 'none' : undefined;
  if (/^D:\d{4,14}Z/.test(t)) return 'utc';
  if (/^D:\d{4,14}[+-]\d{1,2}/.test(t)) return 'offset';
  return 'none';
}

/** A value read as text whatever its type (REG_SZ, or REG_BINARY holding ASCII or UTF-16LE text). */
function text(k: RegKey | undefined, name: string): string {
  const v = k?.value(name);
  if (!v) return '';
  if (v.type === 1 || v.type === 2) return str(k, name);
  if (v.type === 3) {
    const d = v.data();
    return d.length >= 4 && d[1] === 0 && d[3] === 0 && d[0] !== 0 ? utf16z(d) : ascii(d);
  }
  return decodeValue(v.type, v.data()).display;
}

// ---------- Adobe Reader / Acrobat recent files ----------

const adobe: BookmarkDef = {
  id: 'ntuser.adobe',
  group: 'NTUSER',
  section: 'Files and folders',
  label: 'Adobe Reader recent files',
  description: 'PDF files opened in Adobe Reader or Acrobat (cRecentFiles c1 to c100), with page count, size and sDate.',
  run(ctx) {
    const base = 'Software\\Adobe';
    const adobeKey = ctx.hive.get(base);
    if (!adobeKey) return notFound('Adobe Reader recent files', base);
    const rows: Row[] = [];
    for (const product of adobeKey.subkeys()) {
      for (const ver of product.subkeys()) {
        const rf = ver.subkey('AVGeneral')?.subkey('cRecentFiles');
        if (!rf) continue;
        const items = rf.subkeys().filter((c) => /^c\d+$/i.test(c.name));
        items.sort((a, b) => parseInt(a.name.slice(1), 10) - parseInt(b.name.slice(1), 10));
        for (const c of items) {
          const sDate = text(c, 'sDate');
          const size = num(c, 'uFileSize');
          const pages = num(c, 'uPageCount');
          const r = row(ctx, c, `${c.offset}`, {
            app: `${product.name} ${ver.name}`,
            entry: c.name,
            file: text(c, 'tDIText') || text(c, 'tFileName'),
            fileName: text(c, 'tFileName'),
            pages: pages === undefined ? '' : String(pages),
            size: size === undefined ? '' : String(size),
            sDate,
            lastWrite: lastWrite(c),
          }, 'sDate');
          const tz = pdfDateTz(sDate);
          if (tz) r.cellTz = { sDate: tz };
          rows.push(r);
        }
      }
    }
    if (!rows.length) return notFound('Adobe Reader recent files', `${base}\\<product>\\<version>\\AVGeneral\\cRecentFiles`);
    return table(
      'Adobe Reader recent files',
      [
        col('app', 'Product'), col('entry', 'Entry'), col('file', 'File (tDIText)', true), col('fileName', 'File name'),
        col('pages', 'Pages'), col('size', 'Size (bytes)'), col('sDate', 'sDate (as stored)', true), col('lastWrite', 'Key last write (UTC)', true),
      ],
      rows,
      [
        'c1 is the most recent file. When a file is opened the others are pushed down one place, so all the c keys usually share one last write time; use sDate for each file instead (Ch. 4, after Jason Hale).',
        'sDate is a PDF date string (D:YYYYMMDDHHmmSS and an optional zone), shown exactly as stored. Its tag comes from its own text: a +/- offset is OFFSET, Z is UTC, nothing is NO TZ.',
      ],
    );
  },
};

// ---------- MRU-style lists ----------

/** Rows for a key whose values form an MRU list, in the given order. Only the first entry shares the key last write. */
function mruRows(ctx: BookmarkCtx, k: RegKey, source: string, names: string[]): Row[] {
  return names.filter((n) => k.value(n)).map((n, i) =>
    row(ctx, k, `${k.offset}:${n}`, { source, order: String(i + 1), name: n, entry: text(k, n), lastWrite: i === 0 ? lastWrite(k) : '' }, n),
  );
}

const MRU_COLUMNS = [col('source', 'List'), col('order', 'Order'), col('name', 'Value'), col('entry', 'Entry', true), col('lastWrite', 'Key last write (UTC, newest entry only)', true)];
const MRU_NOTE = 'Order 1 is the newest entry. The key last write is when that entry was added, so it is shown on that row only.';

const applets: BookmarkDef = {
  id: 'ntuser.applets',
  group: 'NTUSER',
  section: 'Files and folders',
  label: 'Paint and WordPad recent files',
  description: 'Recent File List of the Paint and WordPad applets.',
  run(ctx) {
    const rows: Row[] = [];
    for (const app of ['Paint', 'Wordpad']) {
      const k = ctx.hive.get(`${CV}\\Applets\\${app}\\Recent File List`);
      if (!k) continue;
      const names = k.values().map((v) => v.name).filter((n) => /^File\d+$/i.test(n));
      names.sort((a, b) => parseInt(a.slice(4), 10) - parseInt(b.slice(4), 10));
      rows.push(...mruRows(ctx, k, app, names));
    }
    if (!rows.length) return notFound('Paint and WordPad recent files', `${CV}\\Applets\\<Paint|Wordpad>\\Recent File List`);
    return table('Paint and WordPad recent files', MRU_COLUMNS, rows, [`${MRU_NOTE} File1 is the newest (Ch. 4).`]);
  },
};

const ACMRU: Record<string, string> = {
  '5001': 'Internet search',
  '5603': 'Files or folders search',
  '5604': 'Word or phrase in a file',
  '5647': 'Computers or people',
};

const acmru: BookmarkDef = {
  id: 'ntuser.acmru',
  group: 'NTUSER',
  section: 'Searches',
  label: 'XP Search Assistant (ACMru)',
  description: 'Terms searched for with the Windows XP Search Assistant.',
  run(ctx) {
    const path = 'Software\\Microsoft\\Search Assistant\\ACMru';
    const k = ctx.hive.get(path);
    if (!k) return notFound('XP Search Assistant (ACMru)', path);
    const rows: Row[] = [];
    for (const s of k.subkeys()) {
      const names = s.values().map((v) => v.name).filter((n) => /^\d+$/.test(n)).sort();
      rows.push(...mruRows(ctx, s, `${s.name} ${ACMRU[s.name] ? `(${ACMRU[s.name]})` : ''}`.trim(), names));
    }
    return table('XP Search Assistant (ACMru)', MRU_COLUMNS, rows, [`${MRU_NOTE} Value 000 is the newest (Ch. 4).`], path);
  },
};

const vnc: BookmarkDef = {
  id: 'ntuser.vnc',
  group: 'NTUSER',
  section: 'Remote access',
  label: 'VNC viewer history',
  description: 'Hosts this user connected to with the RealVNC or ORL VNC viewer.',
  run(ctx) {
    const rows: Row[] = [];
    for (const [path, src] of [['Software\\RealVNC\\vncviewer\\MRU', 'RealVNC'], ['Software\\ORL\\VNCviewer\\MRU', 'ORL VNC']]) {
      const k = ctx.hive.get(path);
      if (!k) continue;
      for (const v of k.values()) {
        rows.push(row(ctx, k, `${k.offset}:${v.name}`, { source: src, name: v.name, entry: text(k, v.name), lastWrite: lastWrite(k) }, v.name));
      }
    }
    if (!rows.length) return notFound('VNC viewer history', 'Software\\RealVNC\\vncviewer\\MRU, Software\\ORL\\VNCviewer\\MRU');
    return table(
      'VNC viewer history',
      [col('source', 'Viewer'), col('name', 'Value'), col('entry', 'Data (as stored)', true), col('lastWrite', 'Key last write (UTC)', true)],
      rows,
      ['Each value is shown as stored, including any "Order" value. The key last write is when the list last changed, not when each host was used (Ch. 4).'],
    );
  },
};

// ---------- Office add-ins (NTUSER and SOFTWARE) ----------

function officeAddinRows(ctx: BookmarkCtx, prefixes: string[]): Row[] {
  const rows: Row[] = [];
  for (const prefix of prefixes) {
    const office = ctx.hive.get(`${prefix}Microsoft\\Office`);
    for (const app of office?.subkeys() || []) {
      const addins = app.subkey('Addins');
      for (const a of addins?.subkeys() || []) {
        const lb = num(a, 'LoadBehavior');
        rows.push(row(ctx, a, `${a.offset}`, {
          app: app.name,
          progId: a.name,
          name: str(a, 'FriendlyName'),
          description: str(a, 'Description'),
          loadBehavior: lb === undefined ? '' : String(lb),
          manifest: str(a, 'Manifest'),
          lastWrite: lastWrite(a),
        }, 'LoadBehavior'));
      }
    }
  }
  return rows;
}

const ADDIN_COLUMNS = [
  col('app', 'Application'), col('progId', 'Add-in (ProgID)', true), col('name', 'Friendly name'), col('description', 'Description'),
  col('loadBehavior', 'LoadBehavior'), col('manifest', 'Manifest', true), col('lastWrite', 'Key last write (UTC)', true),
];
const ADDIN_NOTES = [
  'Office loads these add-ins into Word, Excel, Outlook and the other apps. LoadBehavior is shown as stored; 3 means loaded at startup. An add-in is a way to run code each time an Office app starts.',
  'The DLL for a COM add-in is found through its ProgID under Classes; for an add-in with a Manifest, the manifest path is shown.',
];

const officeAddinsUser: BookmarkDef = {
  id: 'ntuser.officeaddins',
  group: 'NTUSER',
  section: 'Persistence',
  label: 'Office add-ins',
  description: 'Office add-ins registered for this user.',
  run(ctx) {
    const rows = officeAddinRows(ctx, ['Software\\', 'Software\\Wow6432Node\\']);
    if (!rows.length) return notFound('Office add-ins', 'Software\\Microsoft\\Office\\<app>\\Addins');
    return table('Office add-ins (user)', ADDIN_COLUMNS, rows, ADDIN_NOTES);
  },
};

const officeAddinsMachine: BookmarkDef = {
  id: 'software.officeaddins',
  group: 'SOFTWARE',
  section: 'Persistence',
  label: 'Office add-ins',
  description: 'Office add-ins registered for every user.',
  run(ctx) {
    const rows = officeAddinRows(ctx, ['', 'WOW6432Node\\']);
    if (!rows.length) return notFound('Office add-ins', 'Microsoft\\Office\\<app>\\Addins');
    return table('Office add-ins (machine)', ADDIN_COLUMNS, rows, ADDIN_NOTES);
  },
};

// ---------- Programs registered with audio devices ----------

/** Split the PropertyStore default value: "<output device>|<program>%b<input device>". */
export function splitAudioEntry(s: string): { output: string; program: string; input: string } {
  const bar = s.indexOf('|');
  if (bar < 0) return { output: '', program: s, input: '' };
  const rest = s.slice(bar + 1);
  const b = rest.lastIndexOf('%b');
  return { output: s.slice(0, bar), program: b >= 0 ? rest.slice(0, b) : rest, input: b >= 0 ? rest.slice(b + 2) : '' };
}

const audio: BookmarkDef = {
  id: 'ntuser.audio',
  group: 'NTUSER',
  section: 'Execution',
  label: 'Programs that used audio',
  description: 'Programs Windows registered with an audio device for this user (sound mixer settings).',
  run(ctx) {
    const path = 'Software\\Microsoft\\Internet Explorer\\LowRegistry\\Audio\\PolicyConfig\\PropertyStore';
    const k = ctx.hive.get(path);
    if (!k) return notFound('Programs that used audio', path);
    const rows: Row[] = [];
    for (const s of k.subkeys()) {
      const raw = str(s, '');
      const e = splitAudioEntry(raw);
      rows.push(row(ctx, s, `${s.offset}`, { program: e.program, output: e.output, input: e.input, keyName: s.name, lastWrite: lastWrite(s) }, ''));
    }
    rows.sort((a, b) => a.cells.lastWrite.localeCompare(b.cells.lastWrite));
    return table(
      'Programs that used audio',
      [col('program', 'Program', true), col('output', 'Output device', true), col('input', 'Input device', true), col('keyName', 'Key', true), col('lastWrite', 'Key last write (UTC)', true)],
      rows,
      [
        'Windows adds a program here when it first asks for the audio drivers, and the entry stays after the program is removed (Brian Baskin 2014, cited in Ch. 3). Paths use device names such as \\Device\\HarddiskVolume2 instead of drive letters, which can show a program run from a mounted or encrypted volume.',
        'The value is split at "|" and "%b" into output device, program and input device, as described by Baskin; the stored text is in the tree. Sorted by key last write, oldest first.',
      ],
      path,
    );
  },
};

// ---------- SOFTWARE ----------

const landesk: BookmarkDef = {
  id: 'software.landesk',
  group: 'SOFTWARE',
  section: 'Execution',
  label: 'LANDesk program log',
  description: 'Programs recorded by LANDesk software monitoring, with user, run count and first/last started.',
  run(ctx) {
    const rows: Row[] = [];
    let found = false;
    const sub = 'LANDesk\\ManagementSuite\\WinClient\\SoftwareMonitoring\\MonitorLog';
    for (const prefix of ['', 'WOW6432Node\\']) {
      const k = ctx.hive.get(`${prefix}${sub}`);
      if (!k) continue;
      found = true;
      for (const p of k.subkeys()) {
        const t = (n: string) => {
          const v = p.value(n);
          if (!v) return '';
          const d = v.data();
          return d.length >= 8 ? filetimeToString(filetimeFromBytes(d)) : decodeValue(v.type, d).display;
        };
        const runs = num(p, 'Total Runs');
        const dur = num(p, 'Total Duration');
        rows.push(row(ctx, p, `${p.offset}`, {
          program: p.name,
          user: str(p, 'Current User'),
          runs: runs === undefined ? '' : String(runs),
          duration: dur === undefined ? '' : String(dur),
          first: t('First Started'),
          last: t('Last Started'),
          lastWrite: lastWrite(p),
        }, 'Last Started'));
      }
    }
    if (!found) return notFound('LANDesk program log', sub);
    return table(
      'LANDesk program log',
      [
        col('program', 'Program (key name)', true), col('user', 'Current User'), col('runs', 'Total Runs'), col('duration', 'Total Duration (as stored)'),
        col('first', 'First Started (FILETIME, time zone not documented)', true), col('last', 'Last Started (FILETIME, time zone not documented)', true),
        col('lastWrite', 'Key last write (UTC)', true),
      ],
      rows,
      [
        'LANDesk records each program run, often for longer than ShimCache keeps it. "Current User" is the account that ran it most recently (Ch. 3).',
        'First Started and Last Started are decoded as FILETIMEs and carry no time zone tag, because LANDesk does not document which clock it uses.',
      ],
      sub,
    );
  },
};

const networkCards: BookmarkDef = {
  id: 'software.networkcards',
  group: 'SOFTWARE',
  section: 'Network',
  label: 'Network cards',
  description: 'Network adapters listed under NetworkCards, with their interface GUID.',
  run(ctx) {
    const path = 'Microsoft\\Windows NT\\CurrentVersion\\NetworkCards';
    const k = ctx.hive.get(path);
    if (!k) return notFound('Network cards', path);
    const rows = k.subkeys().map((c) => row(ctx, c, `${c.offset}`, { index: c.name, description: str(c, 'Description'), service: str(c, 'ServiceName'), lastWrite: lastWrite(c) }, 'Description'));
    return table(
      'Network cards',
      [col('index', 'Number'), col('description', 'Description'), col('service', 'ServiceName (interface GUID)', true), col('lastWrite', 'Key last write (UTC)', true)],
      rows,
      ['ServiceName is the interface GUID; the same GUID names the adapter\'s key under Tcpip\\Parameters\\Interfaces in the SYSTEM hive (Network interfaces) (Ch. 3).'],
      path,
    );
  },
};

export const NTUSER_ACTIVITY: BookmarkDef[] = [adobe, applets, acmru, vnc, officeAddinsUser, audio];
export const SOFTWARE_ACTIVITY: BookmarkDef[] = [landesk, networkCards, officeAddinsMachine];
