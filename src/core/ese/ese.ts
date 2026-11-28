/**
 * Read-only reader for ESE (Extensible Storage Engine, "JET Blue") databases,
 * the format of SRUDB.dat, Windows.edb, WebCacheV01.dat and others.
 *
 * Reads the file header, the catalog (MSysObjects), table B-trees, fixed /
 * variable / tagged columns, separated long values and compressed values.
 * The bytes passed in are never written to.
 */
import { compressionScheme, decompress, SCHEME_NAMES, UnsupportedCompression } from './compress';

export const ESE_SIGNATURE = 0x89abcdef;

/** JET column types. */
export const enum ColType {
  Nil = 0,
  Bit = 1,
  UnsignedByte = 2,
  Short = 3,
  Long = 4,
  Currency = 5,
  IEEESingle = 6,
  IEEEDouble = 7,
  DateTime = 8,
  Binary = 9,
  Text = 10,
  LongBinary = 11,
  LongText = 12,
  SLV = 13,
  UnsignedLong = 14,
  LongLong = 15,
  GUID = 16,
  UnsignedShort = 17,
}

export const COLTYPE_NAMES: Record<number, string> = {
  0: 'Nil', 1: 'Bit', 2: 'UnsignedByte', 3: 'Short', 4: 'Long', 5: 'Currency', 6: 'IEEESingle',
  7: 'IEEEDouble', 8: 'DateTime', 9: 'Binary', 10: 'Text', 11: 'LongBinary', 12: 'LongText',
  13: 'SLV', 14: 'UnsignedLong', 15: 'LongLong', 16: 'GUID', 17: 'UnsignedShort',
};

const FIXED_SIZE: Record<number, number> = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 4, 7: 8, 8: 8, 14: 4, 15: 8, 16: 16, 17: 2 };

const PAGE_ROOT = 0x1;
const PAGE_LEAF = 0x2;
const PAGE_SPACE_TREE = 0x20;

const TAG_DELETED = 0x2;
const TAG_COMPRESSED_KEY = 0x4;

const TF_COMPRESSED = 0x02;
const TF_SEPARATED = 0x04;
const TF_MULTI = 0x08;
const TF_TWO = 0x10;
const TF_NULL = 0x20;
const TF_ENCRYPTED = 0x40;

const STATE_NAMES: Record<number, string> = {
  1: 'Just created',
  2: 'Dirty shutdown',
  3: 'Clean shutdown',
  4: 'Being converted',
  5: 'Force detach',
};

export interface EseHeader {
  formatVersion: number;
  formatRevision: number;
  pageSize: number;
  state: number;
  stateName: string;
  fileType: number;
  pageCount: number;
}

export interface EseColumn {
  id: number;
  name: string;
  type: number;
  typeName: string;
  /** Declared size (fixed columns) or maximum size. */
  size: number;
  codepage: number;
  kind: 'fixed' | 'variable' | 'tagged';
}

/** A cell value. Times stay as stored (DateTime = OLE days as a number). */
export type EseValue = null | boolean | number | bigint | string | Uint8Array;

export class EseError extends Error {}

class Page {
  readonly flags: number;
  readonly prev: number;
  readonly next: number;
  readonly objid: number;
  private readonly dataStart: number;
  private readonly tagCount: number;
  readonly firstTag: number;
  constructor(readonly db: EseDb, readonly num: number, readonly buf: Uint8Array) {
    const v = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    this.prev = v.getUint32(16, true);
    this.next = v.getUint32(20, true);
    this.objid = v.getUint32(24, true);
    const itagState = v.getUint16(34, true);
    this.flags = v.getUint32(36, true);
    this.dataStart = db.smallPages ? 40 : 80;
    this.tagCount = itagState & 0x0fff;
    this.firstTag = (itagState >> 12) || 1;
  }
  get isLeaf() { return (this.flags & PAGE_LEAF) !== 0; }
  get isRoot() { return (this.flags & PAGE_ROOT) !== 0; }
  get count() { return this.tagCount; }

  tag(i: number): { data: Uint8Array; flags: number } {
    const p = this.buf.length - (i + 1) * 4;
    if (p < this.dataStart) return { data: new Uint8Array(0), flags: 0 };
    const cb = this.buf[p] | (this.buf[p + 1] << 8);
    const ib = this.buf[p + 2] | (this.buf[p + 3] << 8);
    const mask = this.db.smallPages ? 0x1fff : 0x7fff;
    const size = cb & mask;
    const off = ib & mask;
    const start = this.dataStart + off;
    const data = this.buf.subarray(Math.min(start, this.buf.length), Math.min(start + size, this.buf.length));
    let flags = 0;
    if (this.db.smallPages) flags = ib >> 13;
    else if (data.length >= 2) flags = data[1] >> 5;
    return { data, flags };
  }

  /** Key prefix shared by compressed keys on this page (tag 0 on non-root pages). */
  prefix(): Uint8Array {
    return this.isRoot ? new Uint8Array(0) : this.tag(0).data;
  }

  /** Parse node i into key and data. */
  node(i: number): { key: Uint8Array; data: Uint8Array; deleted: boolean } {
    const t = this.tag(i);
    const b = t.data;
    let o = 0;
    let prefixLen = 0;
    if (t.flags & TAG_COMPRESSED_KEY && b.length >= 2) {
      prefixLen = (b[0] | (b[1] << 8)) & 0x1fff;
      o = 2;
    }
    let suffixLen = 0;
    if (b.length >= o + 2) {
      suffixLen = (b[o] | (b[o + 1] << 8)) & 0x1fff;
      o += 2;
    }
    const suffix = b.subarray(o, o + suffixLen);
    o += suffixLen;
    let key = suffix;
    if (prefixLen) {
      const pre = this.prefix();
      key = new Uint8Array(prefixLen + suffix.length);
      key.set(pre.subarray(0, Math.min(prefixLen, pre.length)));
      key.set(suffix, prefixLen);
    }
    return { key, data: b.subarray(o), deleted: (t.flags & TAG_DELETED) !== 0 };
  }
}

export interface LeafNode {
  key: Uint8Array;
  data: Uint8Array;
  page: number;
}

export class EseDb {
  readonly header: EseHeader;
  readonly smallPages: boolean;
  private tablesCache?: EseTable[];
  /** Problems found while reading (bad pages, unsupported values). */
  readonly warnings: string[] = [];

  constructor(readonly bytes: Uint8Array) {
    if (bytes.length < 668) throw new EseError('File is too small to be an ESE database');
    const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (v.getUint32(4, true) !== ESE_SIGNATURE) throw new EseError('Not an ESE database (signature missing)');
    let pageSize = v.getUint32(236, true);
    if (![2048, 4096, 8192, 16384, 32768].includes(pageSize)) pageSize = 4096;
    const state = v.getUint32(52, true);
    this.header = {
      formatVersion: v.getUint32(8, true),
      formatRevision: v.getUint32(232, true),
      pageSize,
      state,
      stateName: STATE_NAMES[state] ?? `Unknown (${state})`,
      fileType: v.getUint32(12, true),
      pageCount: Math.floor(bytes.length / pageSize) - 2,
    };
    this.smallPages = pageSize <= 8192;
  }

  page(num: number): Page {
    const ps = this.header.pageSize;
    const off = (num + 1) * ps;
    if (num < 1 || off + ps > this.bytes.length) throw new EseError(`Page ${num} is outside the file`);
    return new Page(this, num, this.bytes.subarray(off, off + ps));
  }

  /**
   * Every leaf node of the B-tree rooted at `root`, in key order. Nodes
   * flagged deleted are skipped unless `deleted` is true, then only those
   * are returned.
   */
  *walk(root: number, deleted = false): Generator<LeafNode> {
    const seen = new Set<number>();
    const stack: number[] = [root];
    while (stack.length) {
      const num = stack.pop()!;
      if (seen.has(num)) continue;
      seen.add(num);
      let p: Page;
      try {
        p = this.page(num);
      } catch (e) {
        this.warnings.push(String((e as Error).message));
        continue;
      }
      if (p.flags & PAGE_SPACE_TREE) continue;
      if (p.isLeaf) {
        for (let i = p.firstTag; i < p.count; i++) {
          const n = p.node(i);
          if (n.deleted !== deleted) continue;
          yield { key: n.key, data: n.data, page: num };
        }
      } else {
        const kids: number[] = [];
        for (let i = p.firstTag; i < p.count; i++) {
          const n = p.node(i);
          if (n.data.length >= 4) kids.push(n.data[0] | (n.data[1] << 8) | (n.data[2] << 16) | (n.data[3] * 0x1000000));
        }
        for (let i = kids.length - 1; i >= 0; i--) stack.push(kids[i]);
      }
    }
  }

  tables(): EseTable[] {
    if (this.tablesCache) return this.tablesCache;
    const catalog = new EseTable(this, 'MSysObjects', 2, 4, undefined, CATALOG_COLUMNS);
    const byObj = new Map<number, { name: string; fdp: number; lv?: number; cols: EseColumn[] }>();
    const order: number[] = [];
    for (const rec of catalog.records()) {
      const objidTable = rec.number(1);
      const type = rec.number(2);
      const id = rec.number(3);
      const coltypOrPgno = rec.number(4);
      const space = rec.number(5);
      const codepage = rec.number(7);
      const name = rec.text(128);
      if (type === 1) {
        byObj.set(objidTable, { name, fdp: coltypOrPgno, cols: [] });
        order.push(objidTable);
      } else if (type === 2) {
        const t = byObj.get(objidTable);
        if (t) t.cols.push(makeColumn(id, name, coltypOrPgno, space, codepage));
      } else if (type === 4) {
        const t = byObj.get(objidTable);
        if (t) t.lv = coltypOrPgno;
      }
    }
    this.tablesCache = order.map((o) => {
      const t = byObj.get(o)!;
      t.cols.sort((a, b) => a.id - b.id);
      return new EseTable(this, t.name, o, t.fdp, t.lv, t.cols);
    });
    return this.tablesCache;
  }

  table(name: string): EseTable | undefined {
    return this.tables().find((t) => t.name === name);
  }
}

function makeColumn(id: number, name: string, type: number, size: number, codepage: number): EseColumn {
  return {
    id,
    name,
    type,
    typeName: COLTYPE_NAMES[type] ?? `Type ${type}`,
    size,
    codepage,
    kind: id <= 127 ? 'fixed' : id <= 255 ? 'variable' : 'tagged',
  };
}

const CATALOG_COLUMNS: EseColumn[] = [
  makeColumn(1, 'ObjidTable', ColType.Long, 4, 0),
  makeColumn(2, 'Type', ColType.Short, 2, 0),
  makeColumn(3, 'Id', ColType.Long, 4, 0),
  makeColumn(4, 'ColtypOrPgnoFDP', ColType.Long, 4, 0),
  makeColumn(5, 'SpaceUsage', ColType.Long, 4, 0),
  makeColumn(6, 'Flags', ColType.Long, 4, 0),
  makeColumn(7, 'PagesOrLocale', ColType.Long, 4, 0),
  makeColumn(8, 'RootFlag', ColType.Bit, 1, 0),
  makeColumn(9, 'RecordOffset', ColType.Short, 2, 0),
  makeColumn(10, 'LCMapFlags', ColType.Long, 4, 0),
  makeColumn(11, 'KeyMost', ColType.UnsignedShort, 2, 0),
  makeColumn(12, 'LVChunkMax', ColType.Long, 4, 0),
  makeColumn(128, 'Name', ColType.Text, 255, 1252),
];

export class EseTable {
  private fixedOffsets = new Map<number, number>();
  private byId = new Map<number, EseColumn>();
  private lvIndex?: Map<string, { size: number; chunks: { offset: number; data: Uint8Array }[] }>;
  private countCache?: number;

  constructor(
    readonly db: EseDb,
    readonly name: string,
    readonly objid: number,
    readonly fdp: number,
    readonly lvFdp: number | undefined,
    readonly columns: EseColumn[],
  ) {
    let off = 4;
    for (const c of columns) {
      this.byId.set(c.id, c);
      if (c.kind === 'fixed') {
        this.fixedOffsets.set(c.id, off);
        off += FIXED_SIZE[c.type] ?? c.size;
      }
    }
  }

  column(name: string): EseColumn | undefined {
    return this.columns.find((c) => c.name === name);
  }

  *records(): Generator<EseRecord> {
    for (const n of this.db.walk(this.fdp)) yield new EseRecord(this, n.data, n.key);
  }

  /** Records still on the pages but flagged deleted (may be partial). */
  *deletedRecords(): Generator<EseRecord> {
    for (const n of this.db.walk(this.fdp, true)) yield new EseRecord(this, n.data, n.key);
  }

  get count(): number {
    if (this.countCache === undefined) {
      let n = 0;
      for (const _ of this.db.walk(this.fdp)) n++;
      this.countCache = n;
    }
    return this.countCache;
  }

  /** @internal */
  fixedOffset(id: number): number | undefined {
    return this.fixedOffsets.get(id);
  }
  /** @internal */
  col(id: number): EseColumn | undefined {
    return this.byId.get(id);
  }

  /** Read a separated long value by its id (the bytes stored in the record). */
  longValue(ref: Uint8Array): Uint8Array | null {
    if (this.lvFdp === undefined) return null;
    if (!this.lvIndex) {
      this.lvIndex = new Map();
      for (const n of this.db.walk(this.lvFdp)) {
        if (n.key.length === 4 || n.key.length === 8) {
          // Long value root: key = LID (big-endian); data = refcount, size.
          if (n.data.length >= 8) {
            const k = keyHex(n.key);
            const e = this.lvIndex.get(k) ?? { size: 0, chunks: [] };
            e.size = n.data[4] | (n.data[5] << 8) | (n.data[6] << 16) | (n.data[7] * 0x1000000);
            this.lvIndex.set(k, e);
            continue;
          }
        }
        if (n.key.length === 8 || n.key.length === 12) {
          const lid = n.key.subarray(0, n.key.length - 4);
          const o = n.key.length - 4;
          const offset = n.key[o] * 0x1000000 + (n.key[o + 1] << 16) + (n.key[o + 2] << 8) + n.key[o + 3];
          const k = keyHex(lid);
          const e = this.lvIndex.get(k) ?? { size: 0, chunks: [] };
          e.chunks.push({ offset, data: n.data });
          this.lvIndex.set(k, e);
        }
      }
    }
    const rev = ref.slice().reverse();
    const e = this.lvIndex.get(keyHex(rev));
    if (!e) return null;
    e.chunks.sort((a, b) => a.offset - b.offset);
    const parts: Uint8Array[] = [];
    let total = 0;
    for (let i = 0; i < e.chunks.length; i++) {
      const c = e.chunks[i];
      const end = i + 1 < e.chunks.length ? e.chunks[i + 1].offset : e.size;
      let d = c.data;
      if (d.length !== end - c.offset && compressionScheme(d) > 0) d = decompress(d);
      parts.push(d);
      total += d.length;
    }
    const out = new Uint8Array(total);
    let p = 0;
    for (const d of parts) {
      out.set(d, p);
      p += d.length;
    }
    return out;
  }
}

function keyHex(b: Uint8Array): string {
  let s = '';
  for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, '0');
  return s;
}

interface TagEntry {
  id: number;
  start: number;
  end: number;
  flags: number;
}

export class EseRecord {
  private lastFixed: number;
  private lastVar: number;
  private varOffsetsAt: number;
  private varDataAt: number;
  private taggedAt: number;
  private tags?: TagEntry[];

  constructor(readonly table: EseTable, readonly data: Uint8Array, readonly key: Uint8Array) {
    const d = data;
    if (d.length < 4) {
      this.lastFixed = 0;
      this.lastVar = 127;
      this.varOffsetsAt = this.varDataAt = this.taggedAt = d.length;
      return;
    }
    this.lastFixed = d[0];
    this.lastVar = d[1];
    this.varOffsetsAt = d[2] | (d[3] << 8);
    const numVar = Math.max(0, this.lastVar - 127);
    this.varDataAt = this.varOffsetsAt + numVar * 2;
    let tagged = this.varDataAt;
    if (numVar > 0 && this.varDataAt <= d.length) tagged += this.u16(this.varOffsetsAt + (numVar - 1) * 2) & 0x7fff;
    this.taggedAt = tagged;
  }

  private u16(o: number): number {
    return this.data[o] | (this.data[o + 1] << 8);
  }

  private parseTags(): TagEntry[] {
    if (this.tags) return this.tags;
    const out: TagEntry[] = [];
    const d = this.data;
    const base = this.taggedAt;
    if (base + 4 <= d.length) {
      const small = this.table.db.smallPages;
      const firstOff = this.u16(base + 2) & (small ? 0x1fff : 0x7fff);
      const n = Math.floor(firstOff / 4);
      const raw: { id: number; off: number; ext: boolean; nullSmall: boolean }[] = [];
      for (let i = 0; i < n && base + i * 4 + 4 <= d.length; i++) {
        const id = this.u16(base + i * 4);
        const ob = this.u16(base + i * 4 + 2);
        raw.push({
          id,
          off: ob & (small ? 0x1fff : 0x7fff),
          ext: small ? (ob & 0x4000) !== 0 : true,
          nullSmall: small && (ob & 0x2000) !== 0,
        });
      }
      for (let i = 0; i < raw.length; i++) {
        const r = raw[i];
        const end = i + 1 < raw.length ? raw[i + 1].off : d.length - base;
        let start = r.off;
        let flags = 0;
        if (r.ext && base + start < d.length) {
          flags = d[base + start];
          start += 1;
        }
        if (r.nullSmall) flags |= TF_NULL;
        out.push({ id: r.id, start: base + start, end: base + Math.max(start, end), flags });
      }
    }
    this.tags = out;
    return out;
  }

  /** Raw stored bytes of a column (decompressed and long values joined), or null. */
  raw(id: number): Uint8Array | null {
    const c = this.table.col(id);
    const d = this.data;
    if (id <= 127) {
      if (id > this.lastFixed) return null;
      const off = this.table.fixedOffset(id);
      if (off === undefined) return null;
      const bitmapStart = this.varOffsetsAt - Math.floor((this.lastFixed + 7) / 8);
      const bit = id - 1;
      if (bitmapStart >= 0 && (d[bitmapStart + (bit >> 3)] >> (bit & 7)) & 1) return null;
      const size = c ? FIXED_SIZE[c.type] ?? c.size : 0;
      if (off + size > d.length) return null;
      return d.subarray(off, off + size);
    }
    if (id <= 255) {
      if (id > this.lastVar) return null;
      const idx = id - 128;
      const endRaw = this.u16(this.varOffsetsAt + idx * 2);
      if (endRaw & 0x8000) return null;
      const start = idx === 0 ? 0 : this.u16(this.varOffsetsAt + (idx - 1) * 2) & 0x7fff;
      const end = endRaw & 0x7fff;
      if (end <= start) return new Uint8Array(0);
      return d.subarray(this.varDataAt + start, this.varDataAt + end);
    }
    const t = this.parseTags().find((x) => x.id === id);
    if (!t || t.flags & TF_NULL) return null;
    let v = d.subarray(t.start, t.end);
    if (t.flags & (TF_MULTI | TF_TWO)) {
      // Multi-valued column: return the first value only.
      v = firstOfMulti(v, (t.flags & TF_TWO) !== 0);
    }
    if (t.flags & TF_ENCRYPTED) return null;
    if (t.flags & TF_SEPARATED) {
      const lv = this.table.longValue(v);
      if (!lv) this.table.db.warnings.push(`${this.table.name}: long value not found for column ${c?.name ?? id}`);
      return lv;
    }
    if (t.flags & TF_COMPRESSED) {
      try {
        return decompress(v);
      } catch (e) {
        if (e instanceof UnsupportedCompression) {
          this.table.db.warnings.push(`${this.table.name}.${c?.name ?? id}: ${e.message}`);
          return v;
        }
        throw e;
      }
    }
    return v;
  }

  /** Names a compression scheme still applied to a value (for notes). */
  static schemeName(n: number): string {
    return SCHEME_NAMES[n] ?? '';
  }

  number(id: number): number {
    const v = this.get(id);
    if (typeof v === 'number') return v;
    if (typeof v === 'bigint') return Number(v);
    if (typeof v === 'boolean') return v ? 1 : 0;
    return 0;
  }

  text(id: number): string {
    const v = this.get(id);
    return typeof v === 'string' ? v : '';
  }

  get(id: number): EseValue {
    const c = this.table.col(id);
    const b = this.raw(id);
    if (b === null || !c) return b;
    return decodeValue(c, b);
  }
}

function firstOfMulti(v: Uint8Array, two: boolean): Uint8Array {
  if (two) {
    if (v.length < 1) return v;
    const firstLen = v[0];
    return v.subarray(1, 1 + firstLen);
  }
  if (v.length < 2) return v;
  const first = (v[0] | (v[1] << 8)) & 0x7fff;
  const second = v.length >= 4 && first > 2 ? (v[2] | (v[3] << 8)) & 0x7fff : v.length;
  return v.subarray(first, second);
}

const latin1Dec = new TextDecoder('windows-1252');
const utf16Dec = new TextDecoder('utf-16le');

export function decodeValue(c: EseColumn, b: Uint8Array): EseValue {
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const need = (n: number) => b.length >= n;
  switch (c.type) {
    case ColType.Bit:
      return need(1) ? b[0] !== 0 : null;
    case ColType.UnsignedByte:
      return need(1) ? b[0] : null;
    case ColType.Short:
      return need(2) ? v.getInt16(0, true) : null;
    case ColType.UnsignedShort:
      return need(2) ? v.getUint16(0, true) : null;
    case ColType.Long:
      return need(4) ? v.getInt32(0, true) : null;
    case ColType.UnsignedLong:
      return need(4) ? v.getUint32(0, true) : null;
    case ColType.LongLong:
    case ColType.Currency:
      return need(8) ? v.getBigInt64(0, true) : null;
    case ColType.IEEESingle:
      return need(4) ? v.getFloat32(0, true) : null;
    case ColType.IEEEDouble:
    case ColType.DateTime:
      return need(8) ? v.getFloat64(0, true) : null;
    case ColType.Text:
    case ColType.LongText:
      return c.codepage === 1200 ? utf16Dec.decode(b.subarray(0, b.length & ~1)) : latin1Dec.decode(b);
    default:
      return b;
  }
}
