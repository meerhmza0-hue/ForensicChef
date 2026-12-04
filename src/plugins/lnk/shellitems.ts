/**
 * Shell item ID lists (PIDLs) inside LNK files, decoded item by item with
 * every field we can verify: names, file entry size, attributes, the FAT
 * dates, the MFT entry and sequence from the 0xBEEF0004 extension block.
 *
 * FAT (DOS) dates carry no time zone and are shown exactly as stored, with
 * no time zone tag (john, 2026-12-04). Unknown item kinds are kept and shown
 * by their type byte and bytes, never dropped.
 */
import { ByteReader, guidAt, latin1, utf16z } from '../../core/bytes';
import { knownFolder } from '../registry/bookmarks/shellitems';

export interface ShellItem {
  index: number;
  /** Offset of the item inside the ID list (after the 2-byte list size). */
  offset: number;
  size: number;
  type: number;
  kind: string;
  name: string;
  /** Decoded fields, in order. FAT dates are listed with "(no time zone)". */
  fields: [string, string][];
  /** For file entries: MFT entry and sequence from the extension block. */
  mftEntry?: number;
  mftSeq?: number;
  bytes: Uint8Array;
}

/** FAT date (low 16 bits) and time (high 16 bits) as "YYYY-MM-DD HH:MM:SS", '' for 0. */
export function fatDateTime(v: number): string {
  if (!v) return '';
  const date = v & 0xffff;
  const time = v >>> 16;
  const day = date & 0x1f;
  const month = (date >> 5) & 0x0f;
  const year = 1980 + (date >> 9);
  const sec = (time & 0x1f) * 2;
  const min = (time >> 5) & 0x3f;
  const hour = time >> 11;
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${p(year, 4)}-${p(month)}-${p(day)} ${p(hour)}:${p(min)}:${p(sec)}`;
}

function asciiZ(b: Uint8Array): string {
  const z = b.indexOf(0);
  return latin1(z >= 0 ? b.subarray(0, z) : b);
}

const ATTR: [number, string][] = [
  [0x1, 'ReadOnly'], [0x2, 'Hidden'], [0x4, 'System'], [0x10, 'Directory'], [0x20, 'Archive'],
  [0x40, 'Device'], [0x80, 'Normal'], [0x100, 'Temporary'], [0x200, 'SparseFile'], [0x400, 'ReparsePoint'],
  [0x800, 'Compressed'], [0x1000, 'Offline'], [0x2000, 'NotContentIndexed'], [0x4000, 'Encrypted'],
];

export function attrText(v: number): string {
  if (!v) return '';
  const names = ATTR.filter(([b]) => v & b).map(([, n]) => n);
  return `${names.join(', ') || '(none known)'} (0x${v.toString(16).toUpperCase().padStart(8, '0')})`;
}

interface Beef0004 {
  version: number;
  created: string;
  accessed: string;
  mftEntry?: number;
  mftSeq?: number;
  longName: string;
}

/** Find and decode the 0xBEEF0004 extension block in a file entry item. */
function beef0004(item: Uint8Array): Beef0004 | undefined {
  const r = new ByteReader(item);
  for (let i = 4; i + 8 <= item.length; i += 2) {
    if (r.u32(i) !== 0xbeef0004) continue;
    const s = i - 4;
    const size = r.u16(s);
    const version = r.u16(s + 2);
    if (size < 0x14 || s + size > item.length) return undefined;
    const out: Beef0004 = { version, created: fatDateTime(r.u32(s + 8)), accessed: fatDateTime(r.u32(s + 12)), longName: '' };
    let o = 0x12;
    if (version >= 7) {
      const lo = r.u32(s + 20);
      const hi = r.u16(s + 24);
      out.mftEntry = hi * 2 ** 32 + lo;
      out.mftSeq = r.u16(s + 26);
      o += 2 + 8 + 8;
    }
    if (version >= 3) o += 2;
    if (version >= 9) o += 4;
    if (version >= 8) o += 4;
    if (o < size) out.longName = utf16z(item.subarray(s + o, s + size));
    return out;
  }
  return undefined;
}

function decode(item: Uint8Array, index: number, offset: number): ShellItem {
  const r = new ByteReader(item);
  const type = item.length > 2 ? item[2] : 0;
  const cls = type & 0x70;
  const base: ShellItem = { index, offset, size: item.length, type, kind: '', name: '', fields: [], bytes: item };
  const f = base.fields;
  if (type === 0x1f && item.length >= 20) {
    const g = guidAt(item, 4);
    base.kind = 'Root folder';
    base.name = knownFolder(g);
    f.push(['Sort index', `0x${item[3].toString(16).toUpperCase().padStart(2, '0')}`], ['Folder GUID', g]);
    return base;
  }
  if (cls === 0x20) {
    base.kind = 'Volume';
    const letter = asciiZ(item.subarray(3, Math.min(item.length, 23)));
    if (/^[A-Za-z]:\\?$/.test(letter)) {
      base.name = letter.endsWith('\\') ? letter.slice(0, -1) : letter;
      f.push(['Drive', letter]);
    } else if (item.length >= 20) {
      const g = guidAt(item, 4);
      base.name = knownFolder(g);
      f.push(['GUID', g]);
    }
    return base;
  }
  if (cls === 0x30) {
    base.kind = type & 0x01 ? 'Folder' : type & 0x02 ? 'File' : 'File entry';
    if (item.length >= 14) {
      const size = r.u32(4);
      const mod = fatDateTime(r.u32(8));
      const attr = r.u16(12);
      const short = type & 0x04 ? utf16z(item.subarray(14)) : asciiZ(item.subarray(14));
      f.push(['Short name', short]);
      if (size) f.push(['Size', String(size)]);
      if (mod) f.push(['Modified (FAT, no time zone)', mod]);
      if (attr) f.push(['Attributes', attrText(attr)]);
      const ext = beef0004(item);
      base.name = ext?.longName || short;
      if (ext) {
        f.push(['Extension block version', String(ext.version)]);
        if (ext.longName) f.push(['Long name', ext.longName]);
        if (ext.created) f.push(['Created (FAT, no time zone)', ext.created]);
        if (ext.accessed) f.push(['Accessed (FAT, no time zone)', ext.accessed]);
        if (ext.mftEntry !== undefined && (ext.mftEntry || ext.mftSeq)) {
          base.mftEntry = ext.mftEntry;
          base.mftSeq = ext.mftSeq;
          f.push(['MFT entry', String(ext.mftEntry)], ['MFT sequence', String(ext.mftSeq)]);
        }
      }
    }
    return base;
  }
  if (cls === 0x40) {
    base.kind = 'Network location';
    base.name = asciiZ(item.subarray(Math.min(item.length, 5)));
    f.push(['Location', base.name]);
    return base;
  }
  if (type === 0x61) {
    base.kind = 'URI';
    // Flags (1) at 3, data size (2) at 4. Every URI item in the sample has data
    // size 0, then 2 zero bytes, then the URI at 8 (UTF-16 when flag 0x80 is set).
    const flags = item.length >= 4 ? item[3] : 0;
    const dataSize = item.length >= 6 ? r.u16(4) : 0;
    const at = dataSize ? 6 + dataSize : 8;
    const uri = at < item.length ? (flags & 0x80 ? utf16z(item.subarray(at)) : asciiZ(item.subarray(at))) : '';
    base.name = uri;
    if (uri) f.push(['URI', uri]);
    return base;
  }
  if (type === 0x71 && item.length >= 30) {
    base.kind = 'Control panel';
    const g = guidAt(item, 14);
    base.name = knownFolder(g);
    f.push(['GUID', g]);
    return base;
  }
  if (type === 0x74 && latin1(item.subarray(4, 8)) === 'CFSF') {
    base.kind = 'Delegate item';
    const inner = item.subarray(6);
    const ext = beef0004(item);
    const sub = inner.length > 14 ? asciiZ(inner.subarray(14)) : '';
    base.name = ext?.longName || sub;
    if (ext?.longName) f.push(['Long name', ext.longName]);
    if (ext?.mftEntry !== undefined && (ext.mftEntry || ext.mftSeq)) {
      base.mftEntry = ext.mftEntry;
      base.mftSeq = ext.mftSeq;
      f.push(['MFT entry', String(ext.mftEntry)], ['MFT sequence', String(ext.mftSeq)]);
    }
    return base;
  }
  const ext = beef0004(item);
  base.kind = `Shell item 0x${type.toString(16).toUpperCase().padStart(2, '0')}`;
  base.name = ext?.longName ?? '';
  return base;
}

/** Split and decode an ID list's items (without the 2-byte list size). */
export function parseIdList(list: Uint8Array): { items: ShellItem[]; warnings: string[] } {
  const r = new ByteReader(list);
  const items: ShellItem[] = [];
  const warnings: string[] = [];
  let o = 0;
  while (o + 2 <= list.length) {
    const size = r.u16(o);
    if (size === 0) break;
    if (size < 3 || o + size > list.length) { warnings.push(`Shell item at offset ${o} has a size (${size}) that does not fit`); break; }
    items.push(decode(list.subarray(o, o + size), items.length, o));
    o += size;
  }
  return { items, warnings };
}

/** A readable path built from the items: "C:\Users\x\file.txt", "Desktop\notes.txt". */
export function idListPath(items: ShellItem[]): string {
  const names: string[] = [];
  for (let i = 0; i < items.length; i++) {
    const p = items[i];
    if (p.name === 'This PC' && i + 1 < items.length) continue;
    names.push(p.name || `[${p.kind}]`);
  }
  return names.join('\\').replace(/^([A-Za-z]:)\\\\/, '$1\\');
}
