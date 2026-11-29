/**
 * $I30 (directory index) reader: INDX blocks with their active entries and
 * entries still readable in the slack space after them, like MFTECmd.
 */
import type { Column } from '../../core/plugin';
import { latin1 } from '../../core/bytes';
import { filetimeToString } from '../../core/time';
import { applyFixups, dv, fileAttrNames, NAMESPACES, parseFileName, parseIndexEntry, type FileName, type FileRef } from './structs';
import { PlainTable } from './table';

export interface I30Entry {
  offset: number;
  fromSlack: boolean;
  file: FileRef;
  fn: FileName;
  blockVcn: bigint;
}

export interface I30Result {
  blocks: number;
  badFixups: number;
  entries: I30Entry[];
}

const MIN_FT = 119600064000000000n; // 1980-01-01
const MAX_FT = 159548256000000000n; // 2106-08-01

function plausible(fn: FileName | undefined): fn is FileName {
  if (!fn || !fn.name || fn.namespace > 3) return false;
  for (const t of [fn.created, fn.modified, fn.recordChanged, fn.accessed]) if (t < MIN_FT || t > MAX_FT) return false;
  if (fn.allocatedSize < fn.realSize && fn.allocatedSize !== 0n) return false;
  for (let i = 0; i < fn.name.length; i++) if (fn.name.charCodeAt(i) < 0x20) return false;
  return true;
}

export function parseI30(file: Uint8Array, blockSize = 4096): I30Result {
  const out: I30Result = { blocks: 0, badFixups: 0, entries: [] };
  for (let b = 0; b + 0x28 <= file.length; b += blockSize) {
    if (latin1(file.subarray(b, b + 4)) !== 'INDX') continue;
    out.blocks++;
    const { bytes, ok } = applyFixups(file.subarray(b, Math.min(file.length, b + blockSize)));
    if (!ok) out.badFixups++;
    const v = dv(bytes);
    const vcn = v.getBigUint64(0x10, true);
    const first = 0x18 + v.getUint32(0x18, true);
    const used = 0x18 + v.getUint32(0x1c, true);
    const alloc = Math.min(bytes.length, 0x18 + v.getUint32(0x20, true));
    // Active entries: follow the entry lengths up to the last-entry marker.
    let o = first;
    const seen = new Set<number>();
    while (o + 16 <= Math.min(used, bytes.length)) {
      const e = parseIndexEntry(bytes, o);
      if (!e || e.length < 16) break;
      if (e.flags & 2) break; // last entry
      if (e.fn) {
        out.entries.push({ offset: b + o, fromSlack: false, file: e.file, fn: e.fn, blockVcn: vcn });
        seen.add(o);
      }
      o += e.length;
    }
    // Slack: look for whole $FILE_NAME keys at every 8-byte step after the used part.
    for (let s = (used + 7) & ~7; s + 0x52 <= alloc; s += 8) {
      if (seen.has(s)) continue;
      const fn = parseFileName(bytes, s + 16, alloc - s - 16);
      if (!plausible(fn)) continue;
      const e = parseIndexEntry(bytes, s);
      if (!e) continue;
      out.entries.push({ offset: b + s, fromSlack: true, file: e.file, fn, blockVcn: vcn });
    }
  }
  return out;
}

const T = (s: string) => `${s} (UTC)`;

export const I30_COLUMNS: Column[] = [
  { key: 'offset', label: 'Offset', mono: true },
  { key: 'slack', label: 'From slack' },
  { key: 'entry', label: 'Entry', mono: true },
  { key: 'seq', label: 'Sequence', mono: true },
  { key: 'name', label: 'File name' },
  { key: 'nameType', label: 'Name type' },
  { key: 'flags', label: 'Flags' },
  { key: 'parentEntry', label: 'Parent entry', mono: true },
  { key: 'parentSeq', label: 'Parent sequence', mono: true },
  { key: 'parentPath', label: 'Parent path' },
  { key: 'c', label: T('Created'), mono: true },
  { key: 'm', label: T('Modified'), mono: true },
  { key: 'r', label: T('Record changed'), mono: true },
  { key: 'a', label: T('Accessed'), mono: true },
  { key: 'alloc', label: 'Allocated size', mono: true },
  { key: 'real', label: 'Real size', mono: true },
  { key: 'vcn', label: 'Block VCN', mono: true },
];

export function i30Table(id: string, name: string, res: I30Result, parentPath?: (entry: number, seq: number) => string): PlainTable {
  const rows = res.entries.map((e) => ({
    offset: `0x${e.offset.toString(16).toUpperCase()}`,
    slack: e.fromSlack ? 'Yes' : 'No',
    entry: String(e.file.entry),
    seq: String(e.file.seq),
    name: e.fn.name,
    nameType: NAMESPACES[e.fn.namespace] ?? String(e.fn.namespace),
    flags: fileAttrNames(e.fn.flags),
    parentEntry: String(e.fn.parent.entry),
    parentSeq: String(e.fn.parent.seq),
    parentPath: parentPath ? parentPath(e.fn.parent.entry, e.fn.parent.seq) : '',
    c: filetimeToString(e.fn.created),
    m: filetimeToString(e.fn.modified),
    r: filetimeToString(e.fn.recordChanged),
    a: filetimeToString(e.fn.accessed),
    alloc: e.fn.allocatedSize.toString(),
    real: e.fn.realSize.toString(),
    vcn: e.blockVcn.toString(),
  }));
  const notes = ['Slack entries are names left in unused index space. They can show files that were deleted or renamed; they are read as found and can be partly overwritten.'];
  if (res.badFixups) notes.push(`${res.badFixups} INDX block(s) failed the update sequence check.`);
  return new PlainTable(id, name, `Directory index: ${res.blocks} INDX block(s), ${res.entries.filter((e) => !e.fromSlack).length} active and ${res.entries.filter((e) => e.fromSlack).length} slack entries.`, I30_COLUMNS, rows, notes, ['c', 'm', 'r', 'a']);
}
