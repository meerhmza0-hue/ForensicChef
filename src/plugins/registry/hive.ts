/**
 * Windows registry hive (regf) parser, written from the published format
 * description. It only reads the bytes it is given.
 *
 * Offsets stored inside a hive are relative to the start of the hive bins
 * data, which begins right after the 4096-byte base block.
 */
import { ByteReader, latin1, utf16 } from '../../core/bytes';

export const BASE_BLOCK_SIZE = 4096;
export const BIG_DATA_SEGMENT = 16344;
const NO_OFFSET = 0xffffffff;

export interface BaseBlock {
  signatureOk: boolean;
  primarySeq: number;
  secondarySeq: number;
  lastWritten: bigint;
  major: number;
  minor: number;
  fileType: number;
  fileFormat: number;
  rootOffset: number;
  hbinsSize: number;
  clustering: number;
  fileName: string;
  checksumStored: number;
  checksumCalc: number;
  checksumOk: boolean;
  /** Sequence numbers differ or checksum is wrong: changes may sit in logs. */
  dirty: boolean;
}

/** XOR-32 checksum of the first 508 bytes, as Windows computes it. */
export function baseBlockChecksum(r: ByteReader, at = 0): number {
  let x = 0;
  for (let i = 0; i < 0x1fc; i += 4) x ^= r.u32(at + i);
  x >>>= 0;
  if (x === 0xffffffff) return 0xfffffffe;
  if (x === 0) return 1;
  return x;
}

export function parseBaseBlock(r: ByteReader, at = 0): BaseBlock {
  if (!r.inBounds(at, 512)) throw new Error('File is smaller than a registry base block');
  const signatureOk = r.ascii(at, 4) === 'regf';
  const primarySeq = r.u32(at + 4);
  const secondarySeq = r.u32(at + 8);
  const checksumStored = r.u32(at + 0x1fc);
  const checksumCalc = baseBlockChecksum(r, at);
  const nameBytes = r.slice(at + 0x30, 64);
  const fileName = utf16(nameBytes).replace(/\u0000.*$/s, '');
  const checksumOk = checksumStored === checksumCalc;
  return {
    signatureOk,
    primarySeq,
    secondarySeq,
    lastWritten: r.u64(at + 0x0c),
    major: r.u32(at + 0x14),
    minor: r.u32(at + 0x18),
    fileType: r.u32(at + 0x1c),
    fileFormat: r.u32(at + 0x20),
    rootOffset: r.u32(at + 0x24),
    hbinsSize: r.u32(at + 0x28),
    clustering: r.u32(at + 0x2c),
    fileName,
    checksumStored,
    checksumCalc,
    checksumOk,
    dirty: primarySeq !== secondarySeq || !checksumOk,
  };
}

export interface Cell {
  /** Absolute file offset of the cell's size field. */
  abs: number;
  /** Relative (hive) offset of the cell. */
  rel: number;
  size: number;
  allocated: boolean;
  /** Absolute offset of the cell's data (after the size field). */
  data: number;
  dataSize: number;
}

export const KEY_FLAGS: [number, string][] = [
  [0x0001, 'VOLATILE'],
  [0x0002, 'HIVE_EXIT'],
  [0x0004, 'HIVE_ENTRY'],
  [0x0008, 'NO_DELETE'],
  [0x0010, 'SYM_LINK'],
  [0x0020, 'COMP_NAME'],
  [0x0040, 'PREDEF_HANDLE'],
  [0x0080, 'VIRTUAL_SOURCE'],
  [0x0100, 'VIRTUAL_TARGET'],
  [0x0200, 'VIRTUAL_STORE'],
];

export class RegKey {
  readonly hive: Hive;
  /** Relative offset of the nk cell. */
  readonly offset: number;
  readonly name: string;
  readonly flags: number;
  readonly lastWritten: bigint;
  readonly parentOffset: number;
  readonly subkeyCount: number;
  readonly subkeyListOffset: number;
  readonly valueCount: number;
  readonly valueListOffset: number;
  readonly securityOffset: number;
  readonly classOffset: number;
  readonly classLength: number;
  readonly deleted: boolean;
  private _subkeys?: RegKey[];
  private _values?: RegValue[];
  private _path?: string;

  constructor(hive: Hive, offset: number, deleted = false) {
    const r = hive.r;
    const d = BASE_BLOCK_SIZE + offset + 4;
    this.hive = hive;
    this.offset = offset;
    this.deleted = deleted;
    this.flags = r.u16(d + 2);
    this.lastWritten = r.u64(d + 4);
    this.parentOffset = r.u32(d + 0x10);
    this.subkeyCount = r.u32(d + 0x14);
    this.subkeyListOffset = r.u32(d + 0x1c);
    this.valueCount = r.u32(d + 0x24);
    this.valueListOffset = r.u32(d + 0x28);
    this.securityOffset = r.u32(d + 0x2c);
    this.classOffset = r.u32(d + 0x30);
    const nameLen = r.u16(d + 0x48);
    this.classLength = r.u16(d + 0x4a);
    const nameBytes = r.slice(d + 0x4c, nameLen);
    this.name = this.flags & 0x0020 ? latin1(nameBytes) : utf16(nameBytes);
  }

  get isRoot(): boolean {
    return (this.flags & 0x0004) !== 0 && !this.deleted;
  }

  get className(): string {
    if (this.classOffset === NO_OFFSET || this.classLength === 0) return '';
    const c = this.hive.cell(this.classOffset);
    if (!c) return '';
    return utf16(this.hive.r.slice(c.data, Math.min(this.classLength, c.dataSize)));
  }

  /** Path below the root key, e.g. "Software\\Microsoft". Root is "". */
  get path(): string {
    if (this._path !== undefined) return this._path;
    const parts: string[] = [];
    let k: RegKey | undefined = this;
    const seen = new Set<number>();
    while (k && !k.isRoot && !seen.has(k.offset)) {
      seen.add(k.offset);
      parts.push(k.name);
      k = this.hive.keyAt(k.parentOffset);
    }
    if (this.deleted && (!k || !k.isRoot)) parts.push('(unknown parent)');
    this._path = parts.reverse().join('\\');
    return this._path;
  }

  parent(): RegKey | undefined {
    if (this.isRoot) return undefined;
    return this.hive.keyAt(this.parentOffset);
  }

  subkeys(): RegKey[] {
    if (this._subkeys) return this._subkeys;
    const out: RegKey[] = [];
    if (this.subkeyCount > 0 && this.subkeyListOffset !== NO_OFFSET) {
      this.hive.walkSubkeyList(this.subkeyListOffset, out, 0);
    }
    this._subkeys = out;
    return out;
  }

  subkey(name: string): RegKey | undefined {
    const n = name.toLowerCase();
    return this.subkeys().find((k) => k.name.toLowerCase() === n);
  }

  values(): RegValue[] {
    if (this._values) return this._values;
    const out: RegValue[] = [];
    if (this.valueCount > 0 && this.valueListOffset !== NO_OFFSET) {
      const c = this.hive.cell(this.valueListOffset);
      if (c) {
        const n = Math.min(this.valueCount, Math.floor(c.dataSize / 4));
        for (let i = 0; i < n; i++) {
          const off = this.hive.r.u32(c.data + i * 4);
          const v = this.hive.valueAt(off, this.deleted);
          if (v) out.push(v);
          else this.hive.warn(`Key ${this.path || '(root)'}: value ${i} points to an invalid cell`);
        }
      }
    }
    this._values = out;
    return out;
  }

  value(name: string): RegValue | undefined {
    const n = name.toLowerCase();
    return this.values().find((v) => v.name.toLowerCase() === n);
  }

  flagNames(): string {
    return KEY_FLAGS.filter(([f]) => this.flags & f)
      .map(([, n]) => n)
      .join(', ');
  }
}

export class RegValue {
  readonly hive: Hive;
  readonly offset: number;
  /** '' is the key's default value. */
  readonly name: string;
  readonly type: number;
  readonly rawSize: number;
  readonly dataOffset: number;
  readonly flags: number;
  readonly deleted: boolean;
  /** Set when the data could not be read in full. */
  dataNote = '';
  private _data?: Uint8Array;

  constructor(hive: Hive, offset: number, deleted = false) {
    const r = hive.r;
    const d = BASE_BLOCK_SIZE + offset + 4;
    this.hive = hive;
    this.offset = offset;
    this.deleted = deleted;
    const nameLen = r.u16(d + 2);
    this.rawSize = r.u32(d + 4);
    this.dataOffset = r.u32(d + 8);
    this.type = r.u32(d + 0x0c);
    this.flags = r.u16(d + 0x10);
    const nameBytes = r.slice(d + 0x14, nameLen);
    this.name = this.flags & 0x0001 ? latin1(nameBytes) : utf16(nameBytes);
  }

  get inline(): boolean {
    return (this.rawSize & 0x80000000) !== 0;
  }

  get size(): number {
    return this.rawSize & 0x7fffffff;
  }

  /**
   * Bytes after the value's data up to the end of its data cell ("value slack").
   * Not part of the value; may hold older data. Empty for inline and big data.
   */
  slack(): Uint8Array {
    if (this.inline || this.size === 0) return new Uint8Array(0);
    const h = this.hive;
    const c = h.cell(this.dataOffset);
    if (!c) return new Uint8Array(0);
    if (h.base.minor > 3 && this.size > BIG_DATA_SEGMENT && h.r.ascii(c.data, 2) === 'db') return new Uint8Array(0);
    if (this.size >= c.dataSize) return new Uint8Array(0);
    return h.r.slice(c.data + this.size, c.dataSize - this.size);
  }

  /** The value's data bytes (a read-only view where possible). */
  data(): Uint8Array {
    if (this._data) return this._data;
    this._data = this.readData();
    return this._data;
  }

  private readData(): Uint8Array {
    const h = this.hive;
    const size = this.size;
    if (size === 0) return new Uint8Array(0);
    if (this.inline) {
      // Up to 4 bytes stored in the data offset field itself.
      const d = BASE_BLOCK_SIZE + this.offset + 4;
      return h.r.slice(d + 8, Math.min(size, 4));
    }
    const c = h.cell(this.dataOffset);
    if (!c) {
      this.dataNote = 'Data cell offset is invalid';
      return new Uint8Array(0);
    }
    if (this.deleted && c.allocated) {
      this.dataNote = 'Data cell is in use again; data may belong to another value';
    }
    const bigDataPossible = h.base.minor > 3 && size > BIG_DATA_SEGMENT;
    if (bigDataPossible && h.r.ascii(c.data, 2) === 'db') {
      return h.readBigData(c, size, this);
    }
    if (size > c.dataSize) {
      this.dataNote = `Data truncated: cell holds ${c.dataSize} of ${size} bytes`;
      return h.r.slice(c.data, c.dataSize);
    }
    return h.r.slice(c.data, size);
  }
}

export class Hive {
  readonly r: ByteReader;
  readonly base: BaseBlock;
  readonly warnings: string[] = [];
  private keyCache = new Map<number, RegKey | null>();
  private valueCache = new Map<number, RegValue | null>();

  /**
   * @param wholeFile read hbins up to the end of the file instead of stopping
   * where the header says the hive ends. Used only to look for leftover
   * data past that point; the bytes are never changed.
   */
  constructor(bytes: Uint8Array, readonly wholeFile = false) {
    this.r = new ByteReader(bytes);
    this.base = parseBaseBlock(this.r);
    if (!this.base.signatureOk) throw new Error('Not a registry hive (missing "regf" signature)');
  }

  warn(msg: string) {
    if (this.warnings.length < 500) this.warnings.push(msg);
  }

  /** End of the hive bins the header declares (the live hive). */
  get declaredEnd(): number {
    return Math.min(this.r.length, BASE_BLOCK_SIZE + this.base.hbinsSize);
  }

  /** End of hive bins data in the file. */
  get dataEnd(): number {
    if (this.wholeFile) return this.r.length;
    return Math.min(this.r.length, BASE_BLOCK_SIZE + this.base.hbinsSize);
  }

  cell(rel: number): Cell | null {
    if (rel === NO_OFFSET) return null;
    const abs = BASE_BLOCK_SIZE + rel;
    if (rel % 8 !== 0 || !this.r.inBounds(abs, 8) || abs >= this.dataEnd) return null;
    const raw = this.r.i32(abs);
    const size = Math.abs(raw);
    if (size < 8 || !this.r.inBounds(abs, size)) return null;
    return { abs, rel, size, allocated: raw < 0, data: abs + 4, dataSize: size - 4 };
  }

  root(): RegKey {
    const k = this.keyAt(this.base.rootOffset);
    if (!k) throw new Error('Root key could not be read');
    return k;
  }

  keyAt(rel: number, deleted = false): RegKey | undefined {
    const cached = this.keyCache.get(rel);
    if (cached !== undefined) return cached ?? undefined;
    let k: RegKey | null = null;
    const c = this.cell(rel);
    if (c && c.dataSize >= 0x4c && this.r.ascii(c.data, 2) === 'nk') {
      try {
        k = new RegKey(this, rel, deleted || !c.allocated);
      } catch {
        k = null;
      }
    }
    this.keyCache.set(rel, k);
    return k ?? undefined;
  }

  valueAt(rel: number, deleted = false): RegValue | undefined {
    const cached = this.valueCache.get(rel);
    if (cached !== undefined) return cached ?? undefined;
    let v: RegValue | null = null;
    const c = this.cell(rel);
    if (c && c.dataSize >= 0x14 && this.r.ascii(c.data, 2) === 'vk') {
      try {
        v = new RegValue(this, rel, deleted || !c.allocated);
      } catch {
        v = null;
      }
    }
    this.valueCache.set(rel, v);
    return v ?? undefined;
  }

  /** Follow an lf / lh / li / ri subkey list. */
  walkSubkeyList(rel: number, out: RegKey[], depth: number) {
    if (depth > 8) return;
    const c = this.cell(rel);
    if (!c || c.dataSize < 4) return;
    const sig = this.r.ascii(c.data, 2);
    const count = this.r.u16(c.data + 2);
    const base = c.data + 4;
    const push = (off: number) => {
      const k = this.keyAt(off);
      if (k) out.push(k);
      else this.warn(`Subkey list at ${rel} points to an invalid key cell`);
    };
    if (sig === 'lf' || sig === 'lh') {
      const n = Math.min(count, Math.floor((c.dataSize - 4) / 8));
      for (let i = 0; i < n; i++) push(this.r.u32(base + i * 8));
    } else if (sig === 'li') {
      const n = Math.min(count, Math.floor((c.dataSize - 4) / 4));
      for (let i = 0; i < n; i++) push(this.r.u32(base + i * 4));
    } else if (sig === 'ri') {
      const n = Math.min(count, Math.floor((c.dataSize - 4) / 4));
      for (let i = 0; i < n; i++) this.walkSubkeyList(this.r.u32(base + i * 4), out, depth + 1);
    } else {
      this.warn(`Unknown subkey list signature "${sig}" at ${rel}`);
    }
  }

  /** Assemble a value stored as big data ("db" cell with segment list). */
  readBigData(dbCell: Cell, size: number, v: RegValue): Uint8Array {
    const segCount = this.r.u16(dbCell.data + 2);
    const listOff = this.r.u32(dbCell.data + 4);
    const list = this.cell(listOff);
    const out = new Uint8Array(size);
    let pos = 0;
    if (!list) {
      v.dataNote = 'Big data segment list is invalid';
      return out.subarray(0, 0);
    }
    for (let i = 0; i < segCount && pos < size; i++) {
      if ((i + 1) * 4 > list.dataSize) break;
      const seg = this.cell(this.r.u32(list.data + i * 4));
      if (!seg) {
        v.dataNote = `Big data segment ${i} is invalid`;
        break;
      }
      const take = Math.min(BIG_DATA_SEGMENT, size - pos, seg.dataSize);
      out.set(this.r.slice(seg.data, take), pos);
      pos += take;
    }
    if (pos < size && !v.dataNote) v.dataNote = `Big data truncated: ${pos} of ${size} bytes`;
    return out.subarray(0, pos);
  }

  /** Look up a key by path below the root, case-insensitive. */
  get(path: string): RegKey | undefined {
    let k: RegKey | undefined = this.root();
    if (!path) return k;
    for (const part of path.split('\\')) {
      if (!part) continue;
      k = k.subkey(part);
      if (!k) return undefined;
    }
    return k;
  }

  /** Iterate hbins and their cells. */
  *cells(): Generator<Cell & { hbin: number }> {
    let hb = BASE_BLOCK_SIZE;
    const end = this.dataEnd;
    while (hb + 32 <= end) {
      if (this.r.ascii(hb, 4) !== 'hbin') {
        this.warn(`Expected hbin at file offset ${hb}; stopped scanning`);
        return;
      }
      const hbSize = this.r.u32(hb + 8);
      if (hbSize < 4096 || hbSize % 4096 !== 0 || hb + hbSize > end) {
        this.warn(`hbin at file offset ${hb} has invalid size ${hbSize}`);
        return;
      }
      let p = hb + 32;
      const hbEnd = hb + hbSize;
      while (p + 8 <= hbEnd) {
        const raw = this.r.i32(p);
        const size = Math.abs(raw);
        if (size < 8 || size % 8 !== 0 || p + size > hbEnd) break;
        yield {
          abs: p,
          rel: p - BASE_BLOCK_SIZE,
          size,
          allocated: raw < 0,
          data: p + 4,
          dataSize: size - 4,
          hbin: hb,
        };
        p += size;
      }
      hb = hbEnd;
    }
  }
}
