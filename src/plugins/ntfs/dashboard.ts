/**
 * Dashboard findings for the NTFS card. Each is a plain fact from stored
 * values (a flag, a name or path match, a comparison of two stored times),
 * never a verdict.
 */
import { REMOTE_VPN_NAMES } from '../../core/remote-tools';
import type { MftTable } from './mft';
import type { UsnTable } from './usn';
import type { LogTable } from './logfile';

/** Extensions of programs and scripts. */
export const EXEC_EXT = /\.(exe|dll|sys|scr|com|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|msi|msp|lnk|jar|py)$/i;
/** Folders where programs are often dropped by a user (path match only). */
export const USER_PATH = /\\users\\|\\temp\\|\\tmp\\|\\downloads\\|\\appdata\\|\\\$recycle\.bin\\|\\perflogs\\|\\programdata\\/i;

export interface MftCounts {
  slots: number;
  inUse: number;
  notInUseNamed: number;
  directories: number;
  ads: number;
  zone: number;
  extensions: number;
  empty: number;
}

export function mftCounts(m: MftTable): MftCounts {
  let notInUseNamed = 0;
  let directories = 0;
  for (let r = 0; r < m.records; r++) {
    if (m.pathRow[r] >= 0 && !(m.flags[r] & 1)) notInUseNamed++;
    if (m.flags[r] & 1 && m.flags[r] & 2) directories++;
  }
  let zone = 0;
  for (const n of m.adsName) if (/^zone\.identifier$/i.test(n)) zone++;
  return { slots: m.records, inUse: m.inUse, notInUseNamed, directories, ads: m.adsName.length, zone, extensions: m.extensions, empty: m.empty };
}

/** Display rows for records, newest first by a $STANDARD_INFORMATION time (0 created, 2 record changed). */
function newestRows(m: MftTable, pick: (r: number, row: number) => boolean, timeIndex: number, n: number): number[] {
  const firstRow = new Int32Array(m.records).fill(-1);
  for (let i = 0; i < m.order.length; i++) {
    const o = m.order[i];
    if (o < 0) continue;
    const r = m.fnRec.get(o);
    if (firstRow[r] < 0) firstRow[r] = i;
  }
  const out: { i: number; t: bigint }[] = [];
  for (let r = 0; r < m.records; r++) {
    const i = firstRow[r];
    if (i < 0 || !pick(r, m.order[i])) continue;
    out.push({ i, t: m.si[r * 4 + timeIndex] });
  }
  out.sort((a, b) => (a.t < b.t ? 1 : a.t > b.t ? -1 : 0));
  return out.slice(0, n).map((x) => x.i);
}

/** Records not in use that still hold a file name, newest "record changed" first. */
export function deletedRecords(m: MftTable, n = 15): number[] {
  return newestRows(m, (r, row) => !(m.flags[r] & 1) && m.fnNs.get(row) !== 255, 2, n);
}

/** Records whose $SI created time is earlier than their $FN created time. */
export function siBeforeFn(m: MftTable, n = 15): { rows: number[]; total: number } {
  let total = 0;
  const pick = (r: number, row: number) => {
    if (m.fnNs.get(row) === 255) return false;
    const si = m.si[r * 4];
    const fn = m.fnTimes.get(row * 4);
    const yes = si !== 0n && fn !== 0n && si < fn;
    if (yes) total++;
    return yes;
  };
  const rows = newestRows(m, pick, 0, n);
  return { rows, total };
}

/** Zone.Identifier streams (written when a file is downloaded or copied from another zone). */
export function zoneStreams(m: MftTable): number[] {
  const out: number[] = [];
  for (let i = 0; i < m.order.length; i++) {
    const o = m.order[i];
    if (o < 0 && /^zone\.identifier$/i.test(m.adsName[-(o + 1)])) out.push(i);
  }
  return out;
}

/** Programs and scripts under user, temp or download folders, newest $SI created first. */
export function execInUserFolders(m: MftTable, n = 20): { rows: number[]; total: number } {
  let total = 0;
  const pick = (r: number, row: number) => {
    if (m.fnNs.get(row) === 255 || m.flags[r] & 2) return false;
    if (!EXEC_EXT.test(m.fnName[row])) return false;
    const p = m.parentPath(m.fnParent.get(row), m.fnPseq.get(row)).path;
    const yes = USER_PATH.test(p + '\\');
    if (yes) total++;
    return yes;
  };
  return { rows: newestRows(m, pick, 0, n), total };
}

/** Remote access and VPN tool names among .exe file names. */
export function remoteNames(m: MftTable): { tool: string; row: number }[] {
  const out: { tool: string; row: number }[] = [];
  for (let i = 0; i < m.order.length; i++) {
    const o = m.order[i];
    if (o < 0) continue;
    const name = m.fnName[o];
    if (!/\.exe$/i.test(name)) continue;
    for (const [re, tool] of REMOTE_VPN_NAMES) {
      if (re.test(name)) { out.push({ tool, row: i }); break; }
    }
  }
  return out;
}

export interface UsnSummary {
  first: number;
  last: number;
  perDay: { day: string; n: number }[];
}

export function usnSummary(u: UsnTable): UsnSummary {
  let first = -1;
  let last = -1;
  const days = new Map<string, number>();
  for (let i = 0; i < u.count; i++) {
    const t = u.ts.get(i);
    if (!t) continue;
    if (first < 0 || t < u.ts.get(first)) first = i;
    if (last < 0 || t > u.ts.get(last)) last = i;
    const d = u.cell(i, 'ts').slice(0, 10);
    days.set(d, (days.get(d) ?? 0) + 1);
  }
  return { first, last, perDay: [...days.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([day, n]) => ({ day, n })) };
}

/** Newest rows with any of these reason bits (and an optional name test). */
export function usnNewest(u: UsnTable, bits: number, n = 20, name?: RegExp): { rows: number[]; total: number } {
  const all: number[] = [];
  for (let i = 0; i < u.count; i++) {
    if (!(u.reason.get(i) & bits)) continue;
    if (name && !name.test(u.names[i])) continue;
    all.push(i);
  }
  // One row per file and name: the journal writes several records for one change.
  const seen = new Set<string>();
  const out: number[] = [];
  for (let k = all.length - 1; k >= 0 && out.length < n; k--) {
    const i = all[k];
    const key = `${u.entry.get(i)}:${u.seq.get(i)}:${u.names[i]}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(i);
  }
  return { rows: out, total: all.length };
}

/** $LogFile records whose operation is one of `ops` and whose data decoded to a name, newest LSN first. */
export function logNamed(l: LogTable, redoOps: number[], n = 20): { rows: number[]; total: number } {
  const all: number[] = [];
  for (let i = 0; i < l.count; i++) {
    const r = l.res.records[i];
    if (r.recordType !== 1 || !redoOps.includes(r.redoOp)) continue;
    if (!l.dec(i)?.name) continue;
    all.push(i);
  }
  return { rows: all.slice(-n).reverse(), total: all.length };
}

export function logOpCounts(l: LogTable): [string, number][] {
  const m = new Map<string, number>();
  for (let i = 0; i < l.count; i++) {
    const k = l.cell(i, 'redoOp') || 'Checkpoint (client restart)';
    m.set(k, (m.get(k) ?? 0) + 1);
  }
  return [...m.entries()].sort((a, b) => b[1] - a[1]);
}
