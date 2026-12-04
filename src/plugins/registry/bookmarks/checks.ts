/**
 * Batch C from the Windows Registry Forensics (Carvey, 2nd ed.) review:
 * settings that change what evidence exists, and hive-wide checks.
 * Read only; nothing is converted.
 */
import type { Row } from '../../../core/plugin';
import { hasHidden, revealText } from '../../../core/hidden';
import type { RegKey } from '../hive';
import { decodeValue, regMultiString } from '../values';
import { col, currentControlSet, lastWrite, notFound, num, row, str, table, type BookmarkCtx, type BookmarkDef } from './util';
import { settingsTable } from './system2';

// ---------- SYSTEM: settings that change evidence ----------

const DUMP: Record<number, string> = { 0: 'None', 1: 'Complete memory dump', 2: 'Kernel memory dump', 3: 'Small memory dump (minidump)', 7: 'Automatic memory dump' };

const evidenceSettings: BookmarkDef = {
  id: 'system.evidencesettings',
  group: 'SYSTEM',
  section: 'Security settings',
  label: 'Settings that change evidence',
  description: 'Hibernation, crash dumps, file name tunnelling and Windows Firewall: settings that decide which artifacts exist.',
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const c = `${ccs}\\Control`;
    const fw = `${ccs}\\Services\\SharedAccess\\Parameters\\FirewallPolicy`;
    const on = (n: number | undefined) => (n === undefined ? '' : n ? 'Yes' : 'No');
    const t = settingsTable(ctx, 'Settings that change evidence', [
      { key: `${c}\\Power`, value: 'HibernateEnabled', label: 'Hibernation', meaning: (n) => (n === undefined ? '' : n ? 'On (hiberfil.sys may hold memory)' : 'Off'), warn: (n) => n === 0 },
      { key: `${c}\\Power`, value: 'HiberFileSizePercent', label: 'Hibernation file size (%)', meaning: () => '' },
      { key: `${c}\\CrashControl`, value: 'CrashDumpEnabled', label: 'Crash dump type', meaning: (n) => (n === undefined ? '' : DUMP[n] || ''), warn: (n) => n === 0 },
      { key: `${c}\\CrashControl`, value: 'DumpFile', label: 'Crash dump file', meaning: () => '' },
      { key: `${c}\\CrashControl`, value: 'MinidumpDir', label: 'Minidump folder', meaning: () => '' },
      { key: `${c}\\CrashControl`, value: 'Overwrite', label: 'Overwrite existing dump', meaning: on },
      { key: `${c}\\FileSystem`, value: 'MaximumTunnelEntries', label: 'File name tunnelling (max entries)', meaning: (n) => (n === 0 ? 'Off' : n === undefined ? '' : 'On'), warn: (n) => n === 0 },
      { key: `${c}\\FileSystem`, value: 'MaximumTunnelEntryAgeInSeconds', label: 'File name tunnelling (seconds kept)', meaning: () => '' },
      ...['DomainProfile', 'StandardProfile', 'PublicProfile'].flatMap((p) => [
        { key: `${fw}\\${p}`, value: 'EnableFirewall', label: `Firewall: ${p}`, meaning: (n: number | undefined) => (n === undefined ? '' : n ? 'On' : 'Off'), warn: (n: number | undefined) => n === 0 },
        { key: `${fw}\\${p}`, value: 'DisableNotifications', label: `Firewall notifications: ${p}`, meaning: (n: number | undefined) => (n === undefined ? '' : n ? 'Off' : 'On') },
      ]),
    ], [
      `Control set: ${ccs}. Values are shown as stored, with Microsoft's meaning beside them. A setting that is missing uses the Windows default and is not listed.`,
      'File name tunnelling: when a file is deleted or renamed and a new file takes its name within the time kept (15 seconds by default), Windows gives the new file the old file\'s creation time (Microsoft KB 172190). MaximumTunnelEntries 0 turns this off.',
      'Turning off hibernation, crash dumps or the firewall removes artifacts (hiberfil.sys, memory dumps, firewall logs) or changes what can reach the system (Ch. 1).',
    ]);
    // XP / 2003 firewall exceptions (Virut and others added themselves here, Ch. 3).
    for (const p of ['DomainProfile', 'StandardProfile']) {
      const list = ctx.hive.get(`${fw}\\${p}\\AuthorizedApplications\\List`);
      for (const v of list?.values() || []) {
        t.rows.push(row(ctx, list!, `${list!.offset}:${v.name}`, { setting: `Firewall exception: ${p}`, value: str(list, v.name), meaning: 'Program allowed through the firewall', key: `${fw}\\${p}\\AuthorizedApplications\\List` }, v.name));
      }
    }
    return t;
  },
};

const knownDlls: BookmarkDef = {
  id: 'system.knowndlls',
  group: 'SYSTEM',
  section: 'Security settings',
  label: 'KnownDLLs',
  description: 'DLLs that Windows always loads from System32, which protects them from DLL search-order hijacking.',
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const path = `${ccs}\\Control\\Session Manager\\KnownDLLs`;
    const k = ctx.hive.get(path);
    if (!k) return notFound('KnownDLLs', path);
    const rows = k.values().map((v) => row(ctx, k, `${k.offset}:${v.name}`, { name: v.name, dll: v.type === 7 ? regMultiString(v.data()).join(', ') : str(k, v.name) }, v.name));
    return table(
      'KnownDLLs',
      [col('name', 'Value'), col('dll', 'DLL', true)],
      rows,
      [
        `Control set: ${ccs}. Key last write (UTC) ${lastWrite(k)}.`,
        'A DLL listed here is always loaded from System32, so a copy of the same name placed in a program\'s folder is not loaded. A shell extension DLL that is not listed here and has no folder can be hijacked (Ch. 3, see Approved shell extensions).',
      ],
      path,
    );
  },
};

// ---------- NTUSER: Recycle Bin bypass ----------

const recycleSettings: BookmarkDef = {
  id: 'ntuser.recyclesettings',
  group: 'NTUSER',
  section: 'Security settings',
  label: 'Recycle Bin bypass',
  description: 'NukeOnDelete and NoRecycleFiles: settings that delete files at once instead of moving them to the Recycle Bin.',
  run(ctx) {
    const rows: Row[] = [];
    const bb = ctx.hive.get('Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\BitBucket');
    const add = (k: RegKey, name: string, where: string) => {
      const n = num(k, name);
      if (n === undefined) return;
      const r = row(ctx, k, `${k.offset}:${name}`, { where, setting: name, value: String(n), meaning: n ? 'Files are deleted at once (no Recycle Bin)' : 'Recycle Bin used', lastWrite: lastWrite(k) }, name);
      if (n) r.tone = 'warn';
      rows.push(r);
    };
    if (bb) {
      add(bb, 'NukeOnDelete', 'BitBucket');
      for (const vol of bb.subkey('Volume')?.subkeys() || []) add(vol, 'NukeOnDelete', `BitBucket\\Volume\\${vol.name}`);
    }
    const pol = ctx.hive.get('Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer');
    if (pol) add(pol, 'NoRecycleFiles', 'Policies\\Explorer');
    return table(
      'Recycle Bin bypass',
      [col('where', 'Key', true), col('setting', 'Setting'), col('value', 'Value'), col('meaning', 'Meaning'), col('lastWrite', 'Key last write (UTC)', true)],
      rows,
      [rows.length
        ? 'When NukeOnDelete or NoRecycleFiles is 1, deleted files skip the Recycle Bin, so there are no $I/$R files for them. Volume keys are named by volume GUID.'
        : 'No NukeOnDelete or NoRecycleFiles values in this hive, so the Recycle Bin is used as normal.'],
    );
  },
};

// ---------- Hive-wide checks (every hive) ----------

/** Binary values at least this size are listed. */
export const LARGE_BINARY = 4096;
const SCRIPT = /powershell|pwsh|mshta|javascript:|vbscript:|wscript|cscript|frombase64string|-enc(odedcommand)?\s|iex\s*\(|invoke-expression|downloadstring|regsvr32[^\n]*\/i:http/i;

function walk(root: RegKey, visit: (k: RegKey) => void): void {
  const stack: RegKey[] = [root];
  const seen = new Set<number>();
  while (stack.length) {
    const k = stack.pop()!;
    if (seen.has(k.offset)) continue;
    seen.add(k.offset);
    visit(k);
    stack.push(...k.subkeys());
  }
}

export function hiveChecks(ctx: BookmarkCtx): Row[] {
  const rows: Row[] = [];
  walk(ctx.hive.root(), (k) => {
    if (!k.isRoot && hasHidden(k.name)) {
      const r = row(ctx, k, `${k.offset}:name`, { check: 'Hidden characters in key name', key: k.path, value: '', size: '', detail: revealText(k.name), lastWrite: lastWrite(k) });
      r.tone = 'warn';
      rows.push(r);
    }
    for (const v of k.values()) {
      const add = (check: string, detail: string, warn = true) => {
        const r = row(ctx, k, `${k.offset}:${v.name}:${check}`, { check, key: k.path, value: revealText(v.name || '(default)'), size: String(v.size), detail, lastWrite: lastWrite(k) }, v.name);
        if (warn) r.tone = 'warn';
        rows.push(r);
      };
      if (hasHidden(v.name)) add('Hidden characters in value name', revealText(v.name));
      if (v.size === 0 || v.size > 16 * 1024 * 1024) continue;
      const d = v.data();
      if (d.length >= 2 && d[0] === 0x4d && d[1] === 0x5a) add('Data starts with MZ (program)', decodeValue(3, d.subarray(0, 16)).display);
      const isText = v.type === 1 || v.type === 2 || v.type === 7;
      if (isText && v.size < 1024 * 1024) {
        const s = decodeValue(v.type, d).full;
        if (/TVqQAAMAAAAEAAAA|TVpQAAIAAAAEAA/.test(s)) add('Text holds a Base64 program (TVqQ...)', s.slice(0, 160));
        if (SCRIPT.test(s)) add('Script or command text', s.length > 200 ? `${s.slice(0, 200)}…` : s, false);
      }
      if ((v.type === 3 || v.type === 0) && v.size >= LARGE_BINARY) add(`Binary value of ${LARGE_BINARY} bytes or more`, `${v.size} bytes`, false);
    }
  });
  const order = (r: Row) => (r.tone === 'warn' ? 0 : 1);
  rows.sort((a, b) => order(a) - order(b) || Number(b.cells.size || 0) - Number(a.cells.size || 0));
  return rows;
}

function checksBookmark(group: string): BookmarkDef {
  return {
    id: `${group.toLowerCase()}.checks`,
    group,
    section: 'Hive checks',
    label: 'Hive-wide checks',
    description: 'Every key and value in this hive: hidden-character names, data that is a program, script text and large binary values.',
    run(ctx) {
      const rows = hiveChecks(ctx);
      return table(
        'Hive-wide checks',
        [col('check', 'Check'), col('key', 'Key', true), col('value', 'Value'), col('size', 'Size (bytes)'), col('detail', 'Detail', true), col('lastWrite', 'Key last write (UTC)', true)],
        rows,
        [
          'Malware has kept programs, scripts and configuration in registry values, and hidden key and value names with invisible or right-to-left characters (Ch. 1 and 3). These are leads to check, not findings: Windows and installed programs store large binary values and command lines too.',
          `Highlighted rows: hidden characters, data starting with "MZ" (a Windows program), or Base64 text that starts like a program. Not highlighted: script or command words (powershell, mshta, javascript: and similar) and binary values of ${LARGE_BINARY} bytes or more. Use the column filters to narrow the list.`,
          'Deleted keys and values are not included; see Deleted entries.',
        ],
      );
    },
  };
}

export const SYSTEM_CHECKS: BookmarkDef[] = [evidenceSettings, knownDlls, checksBookmark('SYSTEM')];
export const SOFTWARE_CHECKS: BookmarkDef[] = [checksBookmark('SOFTWARE')];
export const NTUSER_CHECKS: BookmarkDef[] = [recycleSettings, checksBookmark('NTUSER')];
export const SAM_CHECKS: BookmarkDef[] = [checksBookmark('SAM')];
