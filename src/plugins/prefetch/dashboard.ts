/**
 * Dashboard findings for Prefetch. Each one is a plain fact from the stored
 * values (a path or name match, a count), never a verdict.
 */
import { REMOTE_VPN_NAMES } from '../../core/remote-tools';
import { filetimeToString } from '../../core/time';
import type { PfEntry } from './index';

/** Admin and dual-use tools often seen in intrusions. Name match only. */
export const DUAL_USE_NAMES: [RegExp, string][] = [
  [/^psexe(c|svc)/i, 'PsExec'],
  [/^paexec/i, 'PAExec'],
  [/^procdump/i, 'ProcDump'],
  [/^mimikatz/i, 'Mimikatz'],
  [/^rclone/i, 'rclone'],
  [/^ngrok/i, 'ngrok'],
  [/^plink|^putty/i, 'PuTTY / plink'],
  [/^winscp/i, 'WinSCP'],
  [/^adfind/i, 'AdFind'],
  [/^sharphound|^bloodhound/i, 'BloodHound'],
  [/^rubeus/i, 'Rubeus'],
  [/^netscan|^advanced_ip_scanner|^advanced ip scanner/i, 'Network scanner'],
  [/^nmap/i, 'Nmap'],
  [/^megasync|^megacmd/i, 'MEGA'],
  [/^wce\.exe|^pwdump|^gsecdump/i, 'Password dumper'],
];

export interface RunEvent {
  entry: PfEntry;
  /** Slot number, 0 = last run. */
  slot: number;
  time: string;
}

/** Every stored run time from every file, newest first. */
export function runTimeline(entries: PfEntry[]): RunEvent[] {
  const out: RunEvent[] = [];
  for (const e of entries) {
    e.pf?.runTimes.forEach((t, slot) => {
      const s = filetimeToString(t);
      if (s) out.push({ entry: e, slot, time: s });
    });
  }
  return out.sort((a, b) => (a.time < b.time ? 1 : a.time > b.time ? -1 : 0));
}

/** Folders where programs are often dropped or run by a user. Path match only. */
export const USER_FOLDER_RE = /\\USERS\\|\\TEMP\\|\\TMP\\|\\DOWNLOADS\\|\\APPDATA\\|\\\$RECYCLE\.BIN\\|\\PERFLOGS\\|\\PROGRAMDATA\\[^\\]+\.EXE$/i;

export function runFromUserFolders(entries: PfEntry[]): PfEntry[] {
  return entries.filter((e) => USER_FOLDER_RE.test(e.exePath)).sort(byLastRun);
}

export function ranOnce(entries: PfEntry[]): PfEntry[] {
  return entries.filter((e) => e.pf?.runCount === 1).sort(byLastRun);
}

export interface NameHit { tool: string; entry: PfEntry }

/** Executable names matching the remote access / VPN and dual-use lists. */
export function toolHits(entries: PfEntry[]): NameHit[] {
  const out: NameHit[] = [];
  for (const e of entries) {
    const name = e.pf?.exeName ?? '';
    if (!name) continue;
    const full = e.exePath || name;
    const hit = REMOTE_VPN_NAMES.find(([re]) => re.test(full) || re.test(name)) ?? DUAL_USE_NAMES.find(([re]) => re.test(name));
    if (hit) out.push({ tool: hit[1], entry: e });
  }
  return out.sort((a, b) => a.tool.localeCompare(b.tool) || byLastRun(a.entry, b.entry));
}

/** Executable names with more than one .pf file, most files first. */
export function sameName(entries: PfEntry[]): { name: string; entries: PfEntry[] }[] {
  const m = new Map<string, PfEntry[]>();
  for (const e of entries) {
    const n = e.pf?.exeName;
    if (n) m.set(n, [...(m.get(n) ?? []), e]);
  }
  return [...m.entries()].filter(([, v]) => v.length > 1).map(([name, v]) => ({ name, entries: v.sort(byLastRun) }))
    .sort((a, b) => b.entries.length - a.entries.length || a.name.localeCompare(b.name));
}

export function byLastRun(a: PfEntry, b: PfEntry): number {
  return a.lastRun < b.lastRun ? 1 : a.lastRun > b.lastRun ? -1 : 0;
}
