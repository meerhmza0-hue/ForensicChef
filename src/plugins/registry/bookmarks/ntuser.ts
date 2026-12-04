import type { Row } from '../../../core/plugin';
import { utf16z } from '../../../core/bytes';
import { filetimeFromBytes, filetimeToString } from '../../../core/time';
import type { RegKey } from '../hive';
import { decodeValue, regString } from '../values';
import { lastWrite, mruListEx, notFound, row, table, type BookmarkCtx, type BookmarkDef } from './util';

const EXPLORER = 'Software\\Microsoft\\Windows\\CurrentVersion\\Explorer';

/** Known folder GUIDs that appear at the start of UserAssist paths. */
const KNOWN_FOLDERS: Record<string, string> = {
  '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}': '%SystemRoot%\\System32',
  '{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}': '%SystemRoot%\\SysWOW64',
  '{F38BF404-1D43-42F2-9305-67DE0B28FC23}': '%SystemRoot%',
  '{6D809377-6AF0-444B-8957-A3773F02200E}': '%ProgramFiles%',
  '{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}': '%ProgramFiles(x86)%',
  '{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}': '%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs',
  '{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}': '%AppData%\\Microsoft\\Windows\\Start Menu\\Programs',
  '{9E3995AB-1F9C-4F13-B827-48B24B6C7174}': '%AppData%\\Microsoft\\Internet Explorer\\Quick Launch\\User Pinned',
  '{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}': '%UserProfile%\\Desktop',
  '{374DE290-123F-4565-9164-39C4925E467B}': '%UserProfile%\\Downloads',
  '{FDD39AD0-238F-46AF-ADB4-6C85480369C7}': '%UserProfile%\\Documents',
};

const USERASSIST_GUIDS: Record<string, string> = {
  '{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}': 'Executables',
  '{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}': 'Shortcuts',
  '{75048700-EF1F-11D0-9888-006097DEACF9}': 'Active Desktop (XP)',
  '{5E6AB780-7743-11CF-A12B-00AA004AE837}': 'Internet toolbar (XP)',
};

export function rot13(s: string): string {
  return s.replace(/[a-zA-Z]/g, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
}

function expandKnownFolder(p: string): string {
  const m = /^\{[0-9A-F-]{36}\}/i.exec(p);
  if (!m) return p;
  const f = KNOWN_FOLDERS[m[0].toUpperCase()];
  return f ? f + p.slice(m[0].length) : p;
}

function recentDocsRows(ctx: BookmarkCtx, k: RegKey, group: string, rows: Row[]) {
  const order = mruListEx(k);
  const ordered = order.length
    ? order.map((n) => k.value(String(n))).filter((v) => !!v)
    : k.values().filter((v) => /^\d+$/.test(v.name));
  ordered.forEach((v, i) => {
    const name = utf16z(v!.data());
    rows.push(
      row(ctx, k, `${k.offset}:${v!.name}`, {
        group,
        order: String(i),
        name,
        value: v!.name,
        lastWrite: i === 0 ? lastWrite(k) : '',
      }, v!.name),
    );
  });
}

const recentDocs: BookmarkDef = {
  id: 'ntuser.recentdocs',
  section: 'Files and folders',
  group: 'NTUSER',
  label: 'RecentDocs',
  description: 'Files and folders recently opened through Explorer, newest first.',
  run(ctx) {
    const path = `${EXPLORER}\\RecentDocs`;
    const k = ctx.hive.get(path);
    if (!k) return notFound('RecentDocs', path);
    const rows: Row[] = [];
    recentDocsRows(ctx, k, '(all)', rows);
    for (const sk of k.subkeys()) recentDocsRows(ctx, sk, sk.name, rows);
    return table(
      'RecentDocs',
      [
        { key: 'group', label: 'Extension' },
        { key: 'order', label: 'MRU order' },
        { key: 'name', label: 'Name' },
        { key: 'value', label: 'Value' },
        { key: 'lastWrite', label: 'Key last write (UTC)', mono: true },
      ],
      rows,
      ['Order comes from MRUListEx (0 = most recent). The key last-write time applies to the order-0 entry only.'],
      path,
    );
  },
};

/**
 * Settings that stop or change UserAssist recording (Ch. 4, MS KB 292504).
 * They do not exist by default, so a note appears only when one is present.
 */
function userAssistSettingNotes(ctx: BookmarkCtx): string[] {
  const notes: string[] = [];
  const settings = ctx.hive.get(`${EXPLORER}\\UserAssist\\Settings`);
  const pol = ctx.hive.get('Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer');
  const val = (k: RegKey | undefined, n: string) => {
    const v = k?.value(n);
    if (!v) return undefined;
    const d = v.data();
    return d.length >= 4 ? new DataView(d.buffer, d.byteOffset, 4).getUint32(0, true) : undefined;
  };
  const noLog = val(settings, 'NoLog');
  const noEnc = val(settings, 'NoEncrypt');
  const noInst = val(pol, 'NoInstrumentation');
  if (noLog !== undefined) notes.push(`UserAssist\\Settings NoLog = ${noLog}. When it is 1, UserAssist recording is turned off, so missing entries may be due to this setting rather than deletion (Ch. 4). Settings key last write (UTC) ${lastWrite(settings)}.`);
  if (noEnc !== undefined) notes.push(`UserAssist\\Settings NoEncrypt = ${noEnc}. When it is 1, new entries are stored without ROT13, so their names will look scrambled here; the raw value name is in the tree (Ch. 4).`);
  if (noInst !== undefined) notes.push(`Policies\\Explorer NoInstrumentation = ${noInst}. When it is 1, Windows does not remember programs run, paths followed or documents used (MS KB 292504, Ch. 4). Key last write (UTC) ${lastWrite(pol)}.`);
  return notes;
}

const userAssist: BookmarkDef = {
  id: 'ntuser.userassist',
  section: 'Execution',
  group: 'NTUSER',
  label: 'UserAssist',
  description: 'Programs launched from the Explorer shell, with run counts and last run time.',
  run(ctx) {
    const path = `${EXPLORER}\\UserAssist`;
    const k = ctx.hive.get(path);
    if (!k) return notFound('UserAssist', path);
    const rows: Row[] = [];
    for (const g of k.subkeys()) {
      const count = g.subkey('Count');
      if (!count) continue;
      const kind = USERASSIST_GUIDS[g.name.toUpperCase()] || g.name;
      for (const v of count.values()) {
        const decoded = rot13(v.name);
        if (decoded.startsWith('UEME_CTL')) continue;
        const d = v.data();
        const dv = new DataView(d.buffer, d.byteOffset, d.byteLength);
        let runs = '', focusCount = '', focusTime = '', last = '';
        if (d.length >= 72) {
          runs = String(dv.getUint32(4, true));
          focusCount = String(dv.getUint32(8, true));
          const ms = dv.getUint32(12, true);
          focusTime = `${Math.floor(ms / 3600000)}h ${Math.floor((ms % 3600000) / 60000)}m ${Math.floor((ms % 60000) / 1000)}s`;
          last = filetimeToString(filetimeFromBytes(d, 60));
        } else if (d.length >= 16) {
          // Shown exactly as stored. Older (XP/Vista) entries are often read as
          // stored minus 5; ForensicChef does not adjust it (john, 2026-11-28).
          runs = String(dv.getUint32(4, true));
          last = filetimeToString(filetimeFromBytes(d, 8));
        }
        rows.push(
          row(ctx, count, `${count.offset}:${v.name}`, {
            kind,
            program: expandKnownFolder(decoded),
            runs,
            focusCount,
            focusTime,
            lastRun: last,
          }, v.name),
        );
      }
    }
    rows.sort((a, b) => (b.cells.lastRun || '').localeCompare(a.cells.lastRun || ''));
    return table(
      'UserAssist',
      [
        { key: 'kind', label: 'Type' },
        { key: 'program', label: 'Program' },
        { key: 'runs', label: 'Run count' },
        { key: 'focusCount', label: 'Focus count' },
        { key: 'focusTime', label: 'Focus time' },
        { key: 'lastRun', label: 'Last run (UTC)', mono: true },
      ],
      rows,
      [
        'Value names are ROT13-decoded. Known folder GUIDs are shown as their usual paths.',
        'Run count is the number exactly as stored. In the older 16-byte format (XP/Vista) the counter is commonly read as stored minus 5; that adjustment is not applied here.',
        ...userAssistSettingNotes(ctx),
      ],
      path,
    );
  },
};

function simpleList(id: string, label: string, sub: string, description: string): BookmarkDef {
  return {
    id,
    group: 'NTUSER',
    section: 'Files and folders',
    label,
    description,
    run(ctx) {
      const path = `${EXPLORER}\\${sub}`;
      const k = ctx.hive.get(path);
      if (!k) return notFound(label, path);
      const rows: Row[] = [];
      const order = mruListEx(k);
      if (order.length) {
        order.forEach((n, i) => {
          const v = k.value(String(n));
          if (v) rows.push(row(ctx, k, v.name, { order: String(i), value: v.name, entry: utf16z(v.data()) }, v.name));
        });
      } else {
        const vals = k.values().filter((v) => v.type === 1 || v.type === 2);
        vals.sort((a, b) => (parseInt(a.name.replace(/\D/g, ''), 10) || 0) - (parseInt(b.name.replace(/\D/g, ''), 10) || 0));
        vals.forEach((v, i) => rows.push(row(ctx, k, v.name, { order: String(i), value: v.name, entry: regString(v.data()) }, v.name)));
      }
      return table(
        label,
        [
          { key: 'order', label: 'Order' },
          { key: 'value', label: 'Value' },
          { key: 'entry', label: 'Entry' },
        ],
        rows,
        [`Key last write (UTC) ${lastWrite(k)}: the time the most recent entry was added.`],
        path,
      );
    },
  };
}

export function runKeyRows(ctx: BookmarkCtx, paths: string[]): { rows: Row[]; found: string[] } {
  const rows: Row[] = [];
  const found: string[] = [];
  for (const p of paths) {
    const k = ctx.hive.get(p);
    if (!k) continue;
    found.push(p);
    for (const v of k.values()) {
      rows.push(
        row(ctx, k, `${k.offset}:${v.name}`, {
          key: p,
          name: v.name || '(default)',
          command: decodeValue(v.type, v.data()).display,
          lastWrite: lastWrite(k),
        }, v.name),
      );
    }
  }
  return { rows, found };
}

/** Notes for Run key tables (Ch. 4, KB 137367). */
export function runNotes(rows: Row[], found: string[]): string[] {
  if (!found.length) return ['No Run keys found in this hive.'];
  const notes = ['RunOnce values are deleted after they run. A RunOnce value whose name starts with "!" is kept, so it runs at every logon like a Run value (Ch. 4).'];
  if (rows.some((r) => /RunOnce$/i.test(r.cells.key) && r.cells.name.startsWith('!'))) notes.push('At least one RunOnce value here starts with "!".');
  return notes;
}

export const RUN_COLUMNS = [
  { key: 'key', label: 'Key' },
  { key: 'name', label: 'Name' },
  { key: 'command', label: 'Command', mono: true },
  { key: 'lastWrite', label: 'Key last write (UTC)', mono: true },
];

const runKeys: BookmarkDef = {
  id: 'ntuser.run',
  section: 'Persistence',
  group: 'NTUSER',
  label: 'Run keys',
  description: 'Programs set to start when this user logs on.',
  run(ctx) {
    const base = 'Software\\Microsoft\\Windows\\CurrentVersion';
    const { rows, found } = runKeyRows(ctx, [
      `${base}\\Run`,
      `${base}\\RunOnce`,
      `${base}\\Policies\\Explorer\\Run`,
      `Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run`,
    ]);
    return table('Run keys (user)', RUN_COLUMNS, rows, runNotes(rows, found));
  },
};

export const NTUSER_BOOKMARKS: BookmarkDef[] = [
  recentDocs,
  userAssist,
  simpleList('ntuser.typedpaths', 'TypedPaths', 'TypedPaths', 'Paths typed into the Explorer address bar.'),
  simpleList('ntuser.wordwheel', 'WordWheelQuery', 'WordWheelQuery', 'Searches typed into Explorer search, newest first.'),
  runKeys,
];
