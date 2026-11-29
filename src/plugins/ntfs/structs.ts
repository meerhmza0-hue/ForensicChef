/**
 * NTFS on-disk structures shared by the $MFT, $LogFile, $I30 and $J readers.
 * Everything here reads bytes and returns new objects; nothing writes to the
 * evidence. Fixups are applied to a private copy.
 */
import { utf16 } from '../../core/bytes';

export const ATTR_NAMES: Record<number, string> = {
  0x10: '$STANDARD_INFORMATION',
  0x20: '$ATTRIBUTE_LIST',
  0x30: '$FILE_NAME',
  0x40: '$OBJECT_ID',
  0x50: '$SECURITY_DESCRIPTOR',
  0x60: '$VOLUME_NAME',
  0x70: '$VOLUME_INFORMATION',
  0x80: '$DATA',
  0x90: '$INDEX_ROOT',
  0xa0: '$INDEX_ALLOCATION',
  0xb0: '$BITMAP',
  0xc0: '$REPARSE_POINT',
  0xd0: '$EA_INFORMATION',
  0xe0: '$EA',
  0xf0: '$PROPERTY_SET',
  0x100: '$LOGGED_UTILITY_STREAM',
};

export function attrName(type: number): string {
  return ATTR_NAMES[type] ?? `0x${type.toString(16).toUpperCase()}`;
}

/** File attribute flags ($STANDARD_INFORMATION, $FILE_NAME, USN records). */
const FILE_ATTR: [number, string][] = [
  [0x1, 'ReadOnly'], [0x2, 'Hidden'], [0x4, 'System'], [0x10, 'Directory'], [0x20, 'Archive'],
  [0x40, 'Device'], [0x80, 'Normal'], [0x100, 'Temporary'], [0x200, 'SparseFile'], [0x400, 'ReparsePoint'],
  [0x800, 'Compressed'], [0x1000, 'Offline'], [0x2000, 'NotContentIndexed'], [0x4000, 'Encrypted'],
  [0x8000, 'IntegrityStream'], [0x10000, 'Virtual'], [0x20000, 'NoScrubData'], [0x40000, 'RecallOnOpen'],
  [0x80000, 'Pinned'], [0x100000, 'Unpinned'], [0x400000, 'RecallOnDataAccess'],
  [0x10000000, 'IsDirectory (index view)'], [0x20000000, 'IsIndexView'],
];

/** Names for the set bits, then any unknown bits in hex. '' for 0. */
export function flagNames(v: number, table: [number, string][] = FILE_ATTR, sep = ' | '): string {
  if (!v) return '';
  const out: string[] = [];
  let rest = v >>> 0;
  for (const [bit, name] of table) {
    if ((rest & bit) >>> 0 === bit >>> 0 && bit) {
      out.push(name);
      rest = (rest & ~bit) >>> 0;
    }
  }
  if (rest) out.push(`0x${rest.toString(16).toUpperCase()}`);
  return out.join(sep);
}

export function fileAttrNames(v: number): string {
  return flagNames(v, FILE_ATTR);
}

export const NAMESPACES = ['POSIX', 'Windows', 'DOS', 'Windows and DOS'];

/** A 64-bit file reference: 48-bit entry number and 16-bit sequence. */
export interface FileRef {
  entry: number;
  seq: number;
}

export function fileRef(v: DataView, o: number): FileRef {
  const lo = v.getUint32(o, true);
  const hi = v.getUint16(o + 4, true);
  return { entry: hi * 0x100000000 + lo, seq: v.getUint16(o + 6, true) };
}

export function dv(b: Uint8Array): DataView {
  return new DataView(b.buffer, b.byteOffset, b.byteLength);
}

/**
 * Apply the update sequence array ("fixups") of a FILE / INDX / RCRD / RSTR
 * block to a private copy. `sector` is the stride (512 for NTFS). The
 * result says whether every sector's check value matched.
 */
export function applyFixups(src: Uint8Array, sector = 512): { bytes: Uint8Array; ok: boolean; checked: boolean } {
  const bytes = src.slice();
  if (bytes.length < 8) return { bytes, ok: false, checked: false };
  const v = dv(bytes);
  const off = v.getUint16(4, true);
  const count = v.getUint16(6, true);
  if (count < 2 || off + count * 2 > bytes.length) return { bytes, ok: false, checked: false };
  const check = v.getUint16(off, true);
  let ok = true;
  for (let i = 1; i < count; i++) {
    const pos = i * sector - 2;
    if (pos + 2 > bytes.length) break;
    if (v.getUint16(pos, true) !== check) ok = false;
    bytes[pos] = bytes[off + i * 2];
    bytes[pos + 1] = bytes[off + i * 2 + 1];
  }
  return { bytes, ok, checked: true };
}

/** $STANDARD_INFORMATION contents. */
export interface StdInfo {
  created: bigint;
  modified: bigint;
  recordChanged: bigint;
  accessed: bigint;
  flags: number;
  maxVersions?: number;
  version?: number;
  classId?: number;
  ownerId?: number;
  securityId?: number;
  quota?: bigint;
  usn?: bigint;
}

export function parseStdInfo(b: Uint8Array, o: number, len: number): StdInfo | undefined {
  if (len < 0x30 || o + 0x30 > b.length) return undefined;
  const v = dv(b);
  const si: StdInfo = {
    created: v.getBigUint64(o, true),
    modified: v.getBigUint64(o + 8, true),
    recordChanged: v.getBigUint64(o + 16, true),
    accessed: v.getBigUint64(o + 24, true),
    flags: v.getUint32(o + 32, true),
    maxVersions: v.getUint32(o + 36, true),
    version: v.getUint32(o + 40, true),
    classId: v.getUint32(o + 44, true),
  };
  if (len >= 0x48 && o + 0x48 <= b.length) {
    si.ownerId = v.getUint32(o + 48, true);
    si.securityId = v.getUint32(o + 52, true);
    si.quota = v.getBigUint64(o + 56, true);
    si.usn = v.getBigUint64(o + 64, true);
  }
  return si;
}

/** $FILE_NAME contents (also the key of $I30 index entries). */
export interface FileName {
  parent: FileRef;
  created: bigint;
  modified: bigint;
  recordChanged: bigint;
  accessed: bigint;
  allocatedSize: bigint;
  realSize: bigint;
  flags: number;
  reparse: number;
  namespace: number;
  name: string;
}

export function parseFileName(b: Uint8Array, o: number, len: number): FileName | undefined {
  if (len < 0x42 || o + 0x42 > b.length) return undefined;
  const v = dv(b);
  const n = b[o + 0x40];
  if (o + 0x42 + n * 2 > b.length || 0x42 + n * 2 > len) return undefined;
  return {
    parent: fileRef(v, o),
    created: v.getBigUint64(o + 8, true),
    modified: v.getBigUint64(o + 16, true),
    recordChanged: v.getBigUint64(o + 24, true),
    accessed: v.getBigUint64(o + 32, true),
    allocatedSize: v.getBigUint64(o + 40, true),
    realSize: v.getBigUint64(o + 48, true),
    flags: v.getUint32(o + 56, true),
    reparse: v.getUint32(o + 60, true),
    namespace: b[o + 0x41],
    name: utf16(b.subarray(o + 0x42, o + 0x42 + n * 2)),
  };
}

/** One attribute record inside a FILE record. */
export interface AttrRecord {
  type: number;
  offset: number;
  length: number;
  nonResident: boolean;
  name: string;
  flags: number;
  id: number;
  /** Resident only: where the value starts and its length. */
  valueOffset?: number;
  valueLength?: number;
  /** Non-resident only. */
  allocatedSize?: bigint;
  realSize?: bigint;
  initializedSize?: bigint;
  startVcn?: bigint;
  lastVcn?: bigint;
  runListOffset?: number;
}

/** Walk the attribute records of a FILE record (fixups already applied). */
export function attributes(b: Uint8Array, first: number, end: number): AttrRecord[] {
  const out: AttrRecord[] = [];
  const v = dv(b);
  let o = first;
  const stop = Math.min(end, b.length);
  while (o + 16 <= stop) {
    const type = v.getUint32(o, true);
    if (type === 0xffffffff) break;
    const length = v.getUint32(o + 4, true);
    if (length < 16 || o + length > stop || length % 8) break;
    const nonResident = b[o + 8] !== 0;
    const nameLen = b[o + 9];
    const nameOff = v.getUint16(o + 10, true);
    const name = nameLen && nameOff + nameLen * 2 <= length ? utf16(b.subarray(o + nameOff, o + nameOff + nameLen * 2)) : '';
    const a: AttrRecord = { type, offset: o, length, nonResident, name, flags: v.getUint16(o + 12, true), id: v.getUint16(o + 14, true) };
    if (!nonResident) {
      if (length >= 0x18) {
        a.valueLength = v.getUint32(o + 16, true);
        a.valueOffset = o + v.getUint16(o + 20, true);
        if (a.valueOffset + a.valueLength > o + length) a.valueLength = Math.max(0, o + length - a.valueOffset);
      }
    } else if (length >= 0x40) {
      a.startVcn = v.getBigUint64(o + 16, true);
      a.lastVcn = v.getBigUint64(o + 24, true);
      a.runListOffset = o + v.getUint16(o + 32, true);
      a.allocatedSize = v.getBigUint64(o + 40, true);
      a.realSize = v.getBigUint64(o + 48, true);
      a.initializedSize = v.getBigUint64(o + 56, true);
    }
    out.push(a);
    o += length;
  }
  return out;
}

/** Run list (data runs) of a non-resident attribute: [length in clusters, LCN or null for sparse]. */
export function runList(b: Uint8Array, o: number, end: number): [number, number | null][] {
  const out: [number, number | null][] = [];
  let lcn = 0;
  while (o < end) {
    const head = b[o++];
    if (!head) break;
    const ls = head & 0xf;
    const os = head >> 4;
    if (!ls || o + ls + os > end) break;
    let len = 0;
    for (let i = 0; i < ls; i++) len += b[o + i] * 2 ** (8 * i);
    o += ls;
    if (!os) {
      out.push([len, null]);
      continue;
    }
    let delta = 0;
    for (let i = 0; i < os; i++) delta += b[o + i] * 2 ** (8 * i);
    if (b[o + os - 1] & 0x80) delta -= 2 ** (8 * os);
    o += os;
    lcn += delta;
    out.push([len, lcn]);
  }
  return out;
}

/** An index entry from $I30 (INDX blocks, $INDEX_ROOT, or $LogFile index operations). */
export interface IndexEntry {
  offset: number;
  file: FileRef;
  length: number;
  keyLength: number;
  flags: number;
  fn?: FileName;
}

export function parseIndexEntry(b: Uint8Array, o: number): IndexEntry | undefined {
  if (o + 16 > b.length) return undefined;
  const v = dv(b);
  const e: IndexEntry = {
    offset: o,
    file: fileRef(v, o),
    length: v.getUint16(o + 8, true),
    keyLength: v.getUint16(o + 10, true),
    flags: v.getUint32(o + 12, true),
  };
  if (e.keyLength >= 0x42 && o + 16 + e.keyLength <= b.length) e.fn = parseFileName(b, o + 16, e.keyLength);
  return e;
}

/** Bytes as a hex string for table cells, capped. */
export function hexCell(b: Uint8Array, max = 64): string {
  const n = Math.min(b.length, max);
  let s = '';
  for (let i = 0; i < n; i++) s += (i ? ' ' : '') + b[i].toString(16).padStart(2, '0').toUpperCase();
  if (b.length > n) s += ' …';
  return s;
}
