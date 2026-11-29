/**
 * USN change journal ($Extend\$UsnJrnl:$J) reader. An exported $J is often
 * several GB, mostly zeros at the start (space Windows has already freed),
 * so it is read in slices, zero runs are skipped, and only the records are
 * kept, as compact columns. Record versions 2, 3 and 4 are read.
 */
import type { Column, EvidenceFile } from '../../core/plugin';
import { Sha256, SLICE } from '../../core/hash';
import { utf16 } from '../../core/bytes';
import { filetimeToString } from '../../core/time';
import { fileAttrNames, flagNames } from './structs';
import { Grow, type LazyTable } from './table';

export const USN_REASONS: [number, string][] = [
  [0x1, 'DataOverwrite'], [0x2, 'DataExtend'], [0x4, 'DataTruncation'], [0x10, 'NamedDataOverwrite'],
  [0x20, 'NamedDataExtend'], [0x40, 'NamedDataTruncation'], [0x100, 'FileCreate'], [0x200, 'FileDelete'],
  [0x400, 'EaChange'], [0x800, 'SecurityChange'], [0x1000, 'RenameOldName'], [0x2000, 'RenameNewName'],
  [0x4000, 'IndexableChange'], [0x8000, 'BasicInfoChange'], [0x10000, 'HardLinkChange'], [0x20000, 'CompressionChange'],
  [0x40000, 'EncryptionChange'], [0x80000, 'ObjectIdChange'], [0x100000, 'ReparsePointChange'], [0x200000, 'StreamChange'],
  [0x400000, 'TransactedChange'], [0x800000, 'IntegrityChange'], [0x1000000, 'DesiredStorageClassChange'], [0x80000000, 'Close'],
];

const SOURCE_INFO: [number, string][] = [[1, 'DataManagement'], [2, 'AuxiliaryData'], [4, 'ReplicationManagement'], [8, 'ClientReplicationManagement']];

export const USN_COLUMNS: Column[] = [
  { key: 'ts', label: 'Timestamp (UTC)', mono: true },
  { key: 'name', label: 'File name' },
  { key: 'ext', label: 'Extension' },
  { key: 'reasons', label: 'Reasons' },
  { key: 'entry', label: 'Entry', mono: true },
  { key: 'seq', label: 'Sequence', mono: true },
  { key: 'parentEntry', label: 'Parent entry', mono: true },
  { key: 'parentSeq', label: 'Parent sequence', mono: true },
  { key: 'parentPath', label: 'Parent path' },
  { key: 'attrs', label: 'File attributes' },
  { key: 'usn', label: 'USN', mono: true },
  { key: 'source', label: 'Source info' },
  { key: 'secId', label: 'Security ID', mono: true },
  { key: 'ver', label: 'Record version', mono: true },
  { key: 'offset', label: 'Offset in file', mono: true },
  { key: 'reasonRaw', label: 'Reasons (raw)', mono: true },
  { key: 'extents', label: 'Ranges (version 4)', mono: true },
];

export interface MaxInfo {
  maxSize: bigint;
  allocationDelta: bigint;
  journalId: bigint;
  lowestValidUsn: bigint;
}

export function parseMax(b: Uint8Array): MaxInfo | undefined {
  if (b.length < 32) return undefined;
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  return { maxSize: v.getBigUint64(0, true), allocationDelta: v.getBigUint64(8, true), journalId: v.getBigUint64(16, true), lowestValidUsn: v.getBigInt64(24, true) as unknown as bigint };
}

/** True when the bytes at `o` look like a USN record header. */
export function usnRecordAt(v: DataView, o: number, avail: number): number {
  if (avail < 0x3c) return 0;
  const len = v.getUint32(o, true);
  if (len < 0x3c || len > 0x10000 || len % 8 || len > avail) return 0;
  const major = v.getUint16(o + 4, true);
  if (major === 2) {
    const nl = v.getUint16(o + 0x38, true);
    const no = v.getUint16(o + 0x3a, true);
    if (no !== 0x3c || no + nl > len || nl % 2) return 0;
    return len;
  }
  if (major === 3) {
    if (len < 0x4c) return 0;
    const nl = v.getUint16(o + 0x48, true);
    const no = v.getUint16(o + 0x4a, true);
    if (no !== 0x4c || no + nl > len || nl % 2) return 0;
    return len;
  }
  if (major === 4) {
    if (len < 0x40) return 0;
    const n = v.getUint16(o + 0x3c, true);
    const es = v.getUint16(o + 0x3e, true);
    if (es !== 16 || 0x40 + n * es > len) return 0;
    return len;
  }
  return 0;
}

export class UsnTable implements LazyTable {
  readonly id = 'usn';
  readonly name = 'USN journal ($J)';
  readonly description = 'Change records written by Windows for files and folders on this volume.';
  readonly columns = USN_COLUMNS;
  notes: string[] = [];
  sha256 = '';
  /** Bytes skipped because they were zero (the freed, sparse part). */
  zeroBytes = 0;
  /** Non-zero bytes that were not part of a readable record. */
  unreadBytes = 0;
  firstDataOffset = -1;

  offset = new Grow((n) => new Float64Array(n), 1 << 16);
  usn = new Grow((n) => new Float64Array(n), 1 << 16);
  ts = new Grow((n) => new BigUint64Array(n), 1 << 16);
  reason = new Grow((n) => new Uint32Array(n), 1 << 16);
  source = new Grow((n) => new Uint32Array(n), 1 << 16);
  secId = new Grow((n) => new Uint32Array(n), 1 << 16);
  attrs = new Grow((n) => new Uint32Array(n), 1 << 16);
  entry = new Grow((n) => new Float64Array(n), 1 << 16);
  seq = new Grow((n) => new Uint16Array(n), 1 << 16);
  pentry = new Grow((n) => new Float64Array(n), 1 << 16);
  pseq = new Grow((n) => new Uint16Array(n), 1 << 16);
  ver = new Grow((n) => new Uint8Array(n), 1 << 16);
  names: string[] = [];
  /** 128-bit file ids that do not fit a 64-bit NTFS reference (ReFS), by row. */
  wideIds = new Map<number, string>();
  extents = new Map<number, string>();
  /** Set when a $MFT is loaded with it. */
  parentPathOf?: (entry: number, seq: number) => string;

  get count() {
    return this.names.length;
  }

  static async open(file: EvidenceFile, progress?: (msg: string, f: number) => void | Promise<void>): Promise<UsnTable> {
    const t = new UsnTable();
    const hash = new Sha256();
    let carry = new Uint8Array(0);
    let carryAt = 0;
    for (let off = 0; off < file.size; off += SLICE) {
      const piece = await file.readRange(off, Math.min(SLICE, file.size - off));
      hash.update(piece);
      let buf = piece;
      let base = off;
      if (carry.length) {
        buf = new Uint8Array(carry.length + piece.length);
        buf.set(carry);
        buf.set(piece, carry.length);
        base = carryAt;
      }
      const last = off + piece.length >= file.size;
      const used = t.scan(buf, base, last);
      carry = buf.slice(used);
      carryAt = base + used;
      await progress?.(`Reading USN records… ${t.count.toLocaleString('en-US')} so far`, Math.min(1, (off + SLICE) / Math.max(1, file.size)));
    }
    t.sha256 = hash.hex();
    if (t.zeroBytes) t.notes.push(`${t.zeroBytes.toLocaleString('en-US')} bytes of zeros were skipped (space Windows has freed at the start of the journal, or padding).`);
    if (t.unreadBytes) t.notes.push(`${t.unreadBytes.toLocaleString('en-US')} non-zero bytes were not a readable USN record and are not shown.`);
    return t;
  }

  /** Read records from `buf` (file offset `base`). Returns how many bytes were used. */
  private scan(buf: Uint8Array, base: number, last: boolean): number {
    const v = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    let o = 0;
    const n = buf.length;
    while (o + 8 <= n) {
      // Zero run: skip quickly.
      if (v.getUint32(o, true) === 0 && v.getUint32(o + 4, true) === 0) {
        let e = o + 8;
        while (e + 8 <= n && v.getUint32(e, true) === 0 && v.getUint32(e + 4, true) === 0) e += 8;
        this.zeroBytes += e - o;
        o = e;
        continue;
      }
      const len = usnRecordAt(v, o, n - o);
      if (!len) {
        // A header that may continue in the next slice.
        if (!last && n - o < 0x10000) {
          const want = v.getUint32(o, true);
          if (want >= 0x3c && want <= 0x10000 && want > n - o) return o;
          if (n - o < 0x3c) return o;
        }
        this.unreadBytes += 8;
        o += 8;
        continue;
      }
      if (this.firstDataOffset < 0) this.firstDataOffset = base + o;
      this.add(v, buf, o, base + o);
      o += len;
    }
    return last ? n : o;
  }

  private add(v: DataView, b: Uint8Array, o: number, fileOffset: number) {
    const major = v.getUint16(o + 4, true);
    const row = this.names.length;
    this.offset.push(fileOffset);
    this.ver.push(major);
    let name = '';
    if (major === 2) {
      this.entry.push(v.getUint32(o + 8, true) + v.getUint16(o + 12, true) * 2 ** 32);
      this.seq.push(v.getUint16(o + 14, true));
      this.pentry.push(v.getUint32(o + 16, true) + v.getUint16(o + 20, true) * 2 ** 32);
      this.pseq.push(v.getUint16(o + 22, true));
      this.usn.push(Number(v.getBigInt64(o + 24, true)));
      this.ts.push(v.getBigUint64(o + 32, true));
      this.reason.push(v.getUint32(o + 40, true));
      this.source.push(v.getUint32(o + 44, true));
      this.secId.push(v.getUint32(o + 48, true));
      this.attrs.push(v.getUint32(o + 52, true));
      name = utf16(b.subarray(o + 0x3c, o + 0x3c + v.getUint16(o + 0x38, true)));
    } else {
      // Versions 3 and 4: 128-bit ids. On NTFS the high 64 bits are zero.
      const hiF = v.getBigUint64(o + 16, true);
      const hiP = v.getBigUint64(o + 32, true);
      this.entry.push(v.getUint32(o + 8, true) + v.getUint16(o + 12, true) * 2 ** 32);
      this.seq.push(v.getUint16(o + 14, true));
      this.pentry.push(v.getUint32(o + 24, true) + v.getUint16(o + 28, true) * 2 ** 32);
      this.pseq.push(v.getUint16(o + 30, true));
      if (hiF || hiP) this.wideIds.set(row, `file ${hiF.toString(16)}${v.getBigUint64(o + 8, true).toString(16).padStart(16, '0')} parent ${hiP.toString(16)}${v.getBigUint64(o + 24, true).toString(16).padStart(16, '0')}`);
      this.usn.push(Number(v.getBigInt64(o + 0x28, true)));
      if (major === 3) {
        this.ts.push(v.getBigUint64(o + 0x30, true));
        this.reason.push(v.getUint32(o + 0x38, true));
        this.source.push(v.getUint32(o + 0x3c, true));
        this.secId.push(v.getUint32(o + 0x40, true));
        this.attrs.push(v.getUint32(o + 0x44, true));
        name = utf16(b.subarray(o + 0x4c, o + 0x4c + v.getUint16(o + 0x48, true)));
      } else {
        // Version 4 (range tracking) has no time stamp, attributes or name.
        this.ts.push(0n);
        this.reason.push(v.getUint32(o + 0x30, true));
        this.source.push(v.getUint32(o + 0x34, true));
        this.secId.push(0);
        this.attrs.push(0);
        const n = v.getUint16(o + 0x3c, true);
        const parts: string[] = [];
        for (let k = 0; k < n && k < 32; k++) parts.push(`${v.getBigInt64(o + 0x40 + k * 16, true)}+${v.getBigInt64(o + 0x48 + k * 16, true)}`);
        this.extents.set(row, parts.join(', ') + (n > 32 ? ` … (${n} ranges)` : ''));
      }
    }
    this.names.push(name);
  }

  cell(i: number, key: string): string {
    switch (key) {
      case 'ts': return filetimeToString(this.ts.get(i));
      case 'name': return this.names[i];
      case 'ext': { const n = this.names[i]; const d = n.lastIndexOf('.'); return d > 0 ? n.slice(d) : ''; }
      case 'reasons': return flagNames(this.reason.get(i), USN_REASONS);
      case 'reasonRaw': return '0x' + this.reason.get(i).toString(16).toUpperCase().padStart(8, '0');
      case 'entry': return String(this.entry.get(i));
      case 'seq': return String(this.seq.get(i));
      case 'parentEntry': return this.ver.get(i) === 4 ? '' : String(this.pentry.get(i));
      case 'parentSeq': return this.ver.get(i) === 4 ? '' : String(this.pseq.get(i));
      case 'parentPath': return this.parentPathOf && this.ver.get(i) !== 4 ? this.parentPathOf(this.pentry.get(i), this.pseq.get(i)) : '';
      case 'attrs': return fileAttrNames(this.attrs.get(i));
      case 'usn': return String(this.usn.get(i));
      case 'source': return flagNames(this.source.get(i), SOURCE_INFO);
      case 'secId': return this.secId.get(i) ? String(this.secId.get(i)) : '';
      case 'ver': return `${this.ver.get(i)}`;
      case 'offset': return '0x' + this.offset.get(i).toString(16).toUpperCase();
      case 'extents': return this.extents.get(i) ?? this.wideIds.get(i) ?? '';
    }
    return '';
  }

  readonly searchHint = 'Search names, paths, reasons. Enter';

  searchText(i: number): string {
    return `${this.names[i]}\u0001${this.cell(i, 'parentPath')}\u0001${this.cell(i, 'reasons')}`;
  }

  times(i: number): string[] {
    const t = this.cell(i, 'ts');
    return t ? [t] : [];
  }

  sortKey(i: number, key: string): number | string | bigint | undefined {
    if (key === 'ts') return this.ts.get(i) || undefined;
    if (key === 'usn') return this.usn.get(i);
    if (key === 'entry') return this.entry.get(i);
    if (key === 'offset') return this.offset.get(i);
    return this.cell(i, key) || undefined;
  }

  /** RenameOldName followed by RenameNewName for the same file: [old row, new row]. */
  renames(): [number, number][] {
    const pending = new Map<string, number>();
    const out: [number, number][] = [];
    for (let i = 0; i < this.count; i++) {
      const r = this.reason.get(i);
      const k = `${this.entry.get(i)}:${this.seq.get(i)}`;
      if (r & 0x1000) pending.set(k, i);
      else if (r & 0x2000) {
        const old = pending.get(k);
        if (old !== undefined) {
          if (this.names[old] !== this.names[i] || this.pentry.get(old) !== this.pentry.get(i)) out.push([old, i]);
          pending.delete(k);
        }
      }
    }
    return out;
  }
}
