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
import { parsePropStore, type PropValue } from './propstore';
import { CP_CATEGORIES, controlPanelItem } from './controlpanel';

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
  /** Properties from a serialized property store inside the item, if any. */
  props?: PropValue[];
  bytes: Uint8Array;
}

/** Find the first "1SPS" property store in an item (its 4-byte size sits just before). */
function itemProps(item: Uint8Array): PropValue[] | undefined {
  for (let o = 4; o + 8 <= item.length; o++) {
    if (item[o + 4] !== 0x31 || item[o + 5] !== 0x53 || item[o + 6] !== 0x50 || item[o + 7] !== 0x53) continue;
    const ps = parsePropStore(item, o, item.length);
    return ps.props.length ? ps.props : undefined;
  }
  return undefined;
}

/** A users property view item (signature 0x23A3DFD5 in root items, 0x10141981 in type 0x00 items). */
function propertyView(base: ShellItem, item: Uint8Array, sig: number): ShellItem {
  base.kind = 'Users property view';
  base.fields.push(['Signature', `0x${sig.toString(16).toUpperCase().padStart(8, '0')}`]);
  const props = itemProps(item);
  if (props) {
    base.props = props;
    base.name = props.find((p) => p.name === 'System.ItemNameDisplay')?.value ?? '';
    for (const p of props) base.fields.push([`${p.name || `${p.fmtid} / ${p.id}`}${p.utc && p.value ? ' (UTC)' : ''}`, p.value]);
  }
  return base;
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
  // Further FILE_ATTRIBUTE_* constants from Microsoft's file attribute list.
  [0x8000, 'IntegrityStream'], [0x10000, 'Virtual'], [0x20000, 'NoScrubData'], [0x40000, 'RecallOnOpen'],
  [0x80000, 'Pinned'], [0x100000, 'Unpinned'], [0x400000, 'RecallOnDataAccess'],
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
  if (type === 0x1f && item.length >= 10 && r.u32(6) === 0x23a3dfd5) return propertyView(base, item, 0x23a3dfd5);
  if (type === 0x01 && item.length >= 12 && r.u32(4) === 0x39de2184) {
    // Control panel category: signature 0x39DE2184 at 4, category number at 8.
    base.kind = 'Control panel category';
    const n = r.u32(8);
    base.name = CP_CATEGORIES[n] ?? `Category ${n}`;
    f.push(['Signature', '0x39DE2184'], ['Category number', String(n)]);
    if (CP_CATEGORIES[n]) f.push(['Category name (Microsoft, Windows 7 and later)', CP_CATEGORIES[n]]);
    return base;
  }
  if (type === 0x00 && item.length >= 10 && r.u32(6) === 0x10141981) return propertyView(base, item, 0x10141981);
  if (type === 0x1f && item.length >= 17 && item[12] === 0x2f && /^[A-Za-z]:\\$/.test(latin1(item.subarray(13, 16)))) {
    // Root item that holds a drive path ("/D:\") at offset 12 instead of a folder GUID.
    base.kind = 'Root folder (drive)';
    base.name = latin1(item.subarray(13, 15));
    f.push(['Drive', latin1(item.subarray(13, 16))]);
    return base;
  }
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
    const cp = controlPanelItem(g);
    base.name = cp || knownFolder(g);
    f.push(['GUID', g]);
    if (cp) f.push(['Item name (Microsoft)', cp]);
    return base;
  }
  if (type === 0x74 && item.length >= 24 && latin1(item.subarray(6, 10)) === 'CFSF') {
    // Delegate item: size(2) type(1) unknown(1) data size(2) "CFSF" at 6, then an
    // inner file entry at 10: size(2) type(1) unknown(1) file size(4) FAT date(4)
    // attributes(2) and the short name at 24.
    base.kind = 'Delegate item';
    const short = asciiZ(item.subarray(24));
    const mod = fatDateTime(r.u32(18));
    const attr = r.u16(22);
    f.push(['Signature', 'CFSF']);
    if (short) f.push(['Short name', short]);
    if (mod) f.push(['Modified (FAT, no time zone)', mod]);
    if (attr) f.push(['Attributes', attrText(attr)]);
    const ext = beef0004(item);
    base.name = ext?.longName || short;
    pushExt(base, ext);
    return base;
  }
  const ext = beef0004(item);
  base.kind = `Shell item 0x${type.toString(16).toUpperCase().padStart(2, '0')}`;
  base.name = ext?.longName ?? '';
  pushExt(base, ext);
  return base;
}

function pushExt(base: ShellItem, ext: Beef0004 | undefined): void {
  if (!ext) return;
  const f = base.fields;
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
