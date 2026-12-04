// tools/run-bookmarks.ts
import { mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";

// src/core/bytes.ts
var ByteReader = class {
  bytes;
  view;
  constructor(bytes) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }
  get length() {
    return this.bytes.length;
  }
  inBounds(offset, size) {
    return offset >= 0 && size >= 0 && offset + size <= this.bytes.length;
  }
  u8(o) {
    return this.view.getUint8(o);
  }
  u16(o) {
    return this.view.getUint16(o, true);
  }
  u32(o) {
    return this.view.getUint32(o, true);
  }
  i32(o) {
    return this.view.getInt32(o, true);
  }
  u64(o) {
    return this.view.getBigUint64(o, true);
  }
  u32be(o) {
    return this.view.getUint32(o, false);
  }
  /** A view (not a copy) of a slice. Callers must treat it as read-only. */
  slice(o, size) {
    const start = Math.max(0, Math.min(o, this.bytes.length));
    const end = Math.max(start, Math.min(o + size, this.bytes.length));
    return this.bytes.subarray(start, end);
  }
  ascii(o, size) {
    return latin1(this.slice(o, size));
  }
};
function latin1(b) {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return s;
}
var utf16Decoder = new TextDecoder("utf-16le", { fatal: false });
function utf16(b) {
  const even = b.length & ~1;
  return utf16Decoder.decode(b.subarray(0, even));
}
function utf16z(b) {
  const s = utf16(b);
  const nul = s.indexOf("\0");
  return nul >= 0 ? s.slice(0, nul) : s;
}
function hex(b, max = Infinity) {
  const n = Math.min(b.length, max);
  let s = "";
  for (let i = 0; i < n; i++) {
    if (i) s += " ";
    s += b[i].toString(16).padStart(2, "0").toUpperCase();
  }
  if (b.length > n) s += " \u2026";
  return s;
}
function hex32(n) {
  return "0x" + (n >>> 0).toString(16).toUpperCase().padStart(8, "0");
}
function guidAt(b, o = 0) {
  if (b.length < o + 16) return "";
  const v = new DataView(b.buffer, b.byteOffset + o, 16);
  const h = (n, w) => n.toString(16).padStart(w, "0");
  const d1 = h(v.getUint32(0, true), 8);
  const d2 = h(v.getUint16(4, true), 4);
  const d3 = h(v.getUint16(6, true), 4);
  let d4 = "";
  for (let i = 8; i < 10; i++) d4 += h(v.getUint8(i), 2);
  let d5 = "";
  for (let i = 10; i < 16; i++) d5 += h(v.getUint8(i), 2);
  return `{${d1}-${d2}-${d3}-${d4}-${d5}}`.toUpperCase();
}

// src/core/time.ts
var EPOCH_DIFF_100NS = 116444736000000000n;
function filetimeToString(ft2) {
  if (ft2 === 0n) return "";
  if (ft2 < 0n || ft2 > 2650467743999999999n) return "";
  const unix100ns = ft2 - EPOCH_DIFF_100NS;
  let ms = unix100ns / 10000n;
  let frac = unix100ns % 10000000n;
  if (frac < 0n) {
    frac += 10000000n;
  }
  if (unix100ns < 0n && unix100ns % 10000n !== 0n) ms -= 1n;
  const d = new Date(Number(ms));
  if (isNaN(d.getTime())) return "";
  const iso = d.toISOString();
  return iso.slice(0, 10) + " " + iso.slice(11, 19) + "." + frac.toString().padStart(7, "0");
}
function filetimeFromBytes(b, o = 0) {
  if (b.length < o + 8) return 0n;
  return new DataView(b.buffer, b.byteOffset + o, 8).getBigUint64(0, true);
}
function unixToString(sec) {
  if (!sec) return "";
  const d = new Date(sec * 1e3);
  if (isNaN(d.getTime())) return "";
  const iso = d.toISOString();
  return iso.slice(0, 10) + " " + iso.slice(11, 19);
}

// src/plugins/registry/hive.ts
var BASE_BLOCK_SIZE = 4096;
var BIG_DATA_SEGMENT = 16344;
var NO_OFFSET = 4294967295;
function baseBlockChecksum(r, at = 0) {
  let x = 0;
  for (let i = 0; i < 508; i += 4) x ^= r.u32(at + i);
  x >>>= 0;
  if (x === 4294967295) return 4294967294;
  if (x === 0) return 1;
  return x;
}
function parseBaseBlock(r, at = 0) {
  if (!r.inBounds(at, 512)) throw new Error("File is smaller than a registry base block");
  const signatureOk = r.ascii(at, 4) === "regf";
  const primarySeq = r.u32(at + 4);
  const secondarySeq = r.u32(at + 8);
  const checksumStored = r.u32(at + 508);
  const checksumCalc = baseBlockChecksum(r, at);
  const nameBytes = r.slice(at + 48, 64);
  const fileName = utf16(nameBytes).replace(/\u0000.*$/s, "");
  const checksumOk = checksumStored === checksumCalc;
  return {
    signatureOk,
    primarySeq,
    secondarySeq,
    lastWritten: r.u64(at + 12),
    major: r.u32(at + 20),
    minor: r.u32(at + 24),
    fileType: r.u32(at + 28),
    fileFormat: r.u32(at + 32),
    rootOffset: r.u32(at + 36),
    hbinsSize: r.u32(at + 40),
    clustering: r.u32(at + 44),
    fileName,
    checksumStored,
    checksumCalc,
    checksumOk,
    dirty: primarySeq !== secondarySeq || !checksumOk
  };
}
var KEY_FLAGS = [
  [1, "VOLATILE"],
  [2, "HIVE_EXIT"],
  [4, "HIVE_ENTRY"],
  [8, "NO_DELETE"],
  [16, "SYM_LINK"],
  [32, "COMP_NAME"],
  [64, "PREDEF_HANDLE"],
  [128, "VIRTUAL_SOURCE"],
  [256, "VIRTUAL_TARGET"],
  [512, "VIRTUAL_STORE"]
];
var RegKey = class {
  hive;
  /** Relative offset of the nk cell. */
  offset;
  name;
  flags;
  lastWritten;
  parentOffset;
  subkeyCount;
  subkeyListOffset;
  valueCount;
  valueListOffset;
  securityOffset;
  classOffset;
  classLength;
  deleted;
  _subkeys;
  _values;
  _path;
  constructor(hive, offset, deleted = false) {
    const r = hive.r;
    const d = BASE_BLOCK_SIZE + offset + 4;
    this.hive = hive;
    this.offset = offset;
    this.deleted = deleted;
    this.flags = r.u16(d + 2);
    this.lastWritten = r.u64(d + 4);
    this.parentOffset = r.u32(d + 16);
    this.subkeyCount = r.u32(d + 20);
    this.subkeyListOffset = r.u32(d + 28);
    this.valueCount = r.u32(d + 36);
    this.valueListOffset = r.u32(d + 40);
    this.securityOffset = r.u32(d + 44);
    this.classOffset = r.u32(d + 48);
    const nameLen = r.u16(d + 72);
    this.classLength = r.u16(d + 74);
    const nameBytes = r.slice(d + 76, nameLen);
    this.name = this.flags & 32 ? latin1(nameBytes) : utf16(nameBytes);
  }
  get isRoot() {
    return (this.flags & 4) !== 0 && !this.deleted;
  }
  get className() {
    if (this.classOffset === NO_OFFSET || this.classLength === 0) return "";
    const c = this.hive.cell(this.classOffset);
    if (!c) return "";
    return utf16(this.hive.r.slice(c.data, Math.min(this.classLength, c.dataSize)));
  }
  /** Path below the root key, e.g. "Software\\Microsoft". Root is "". */
  get path() {
    if (this._path !== void 0) return this._path;
    const parts = [];
    let k = this;
    const seen = /* @__PURE__ */ new Set();
    while (k && !k.isRoot && !seen.has(k.offset)) {
      seen.add(k.offset);
      parts.push(k.name);
      k = this.hive.keyAt(k.parentOffset);
    }
    if (this.deleted && (!k || !k.isRoot)) parts.push("(unknown parent)");
    this._path = parts.reverse().join("\\");
    return this._path;
  }
  parent() {
    if (this.isRoot) return void 0;
    return this.hive.keyAt(this.parentOffset);
  }
  subkeys() {
    if (this._subkeys) return this._subkeys;
    const out2 = [];
    if (this.subkeyCount > 0 && this.subkeyListOffset !== NO_OFFSET) {
      this.hive.walkSubkeyList(this.subkeyListOffset, out2, 0);
    }
    this._subkeys = out2;
    return out2;
  }
  subkey(name) {
    const n = name.toLowerCase();
    return this.subkeys().find((k) => k.name.toLowerCase() === n);
  }
  values() {
    if (this._values) return this._values;
    const out2 = [];
    if (this.valueCount > 0 && this.valueListOffset !== NO_OFFSET) {
      const c = this.hive.cell(this.valueListOffset);
      if (c) {
        const n = Math.min(this.valueCount, Math.floor(c.dataSize / 4));
        for (let i = 0; i < n; i++) {
          const off = this.hive.r.u32(c.data + i * 4);
          const v = this.hive.valueAt(off, this.deleted);
          if (v) out2.push(v);
          else this.hive.warn(`Key ${this.path || "(root)"}: value ${i} points to an invalid cell`);
        }
      }
    }
    this._values = out2;
    return out2;
  }
  value(name) {
    const n = name.toLowerCase();
    return this.values().find((v) => v.name.toLowerCase() === n);
  }
  flagNames() {
    return KEY_FLAGS.filter(([f]) => this.flags & f).map(([, n]) => n).join(", ");
  }
};
var RegValue = class {
  hive;
  offset;
  /** '' is the key's default value. */
  name;
  type;
  rawSize;
  dataOffset;
  flags;
  deleted;
  /** Set when the data could not be read in full. */
  dataNote = "";
  _data;
  constructor(hive, offset, deleted = false) {
    const r = hive.r;
    const d = BASE_BLOCK_SIZE + offset + 4;
    this.hive = hive;
    this.offset = offset;
    this.deleted = deleted;
    const nameLen = r.u16(d + 2);
    this.rawSize = r.u32(d + 4);
    this.dataOffset = r.u32(d + 8);
    this.type = r.u32(d + 12);
    this.flags = r.u16(d + 16);
    const nameBytes = r.slice(d + 20, nameLen);
    this.name = this.flags & 1 ? latin1(nameBytes) : utf16(nameBytes);
  }
  get inline() {
    return (this.rawSize & 2147483648) !== 0;
  }
  get size() {
    return this.rawSize & 2147483647;
  }
  /**
   * Bytes after the value's data up to the end of its data cell ("value slack").
   * Not part of the value; may hold older data. Empty for inline and big data.
   */
  slack() {
    if (this.inline || this.size === 0) return new Uint8Array(0);
    const h = this.hive;
    const c = h.cell(this.dataOffset);
    if (!c) return new Uint8Array(0);
    if (h.base.minor > 3 && this.size > BIG_DATA_SEGMENT && h.r.ascii(c.data, 2) === "db") return new Uint8Array(0);
    if (this.size >= c.dataSize) return new Uint8Array(0);
    return h.r.slice(c.data + this.size, c.dataSize - this.size);
  }
  /** The value's data bytes (a read-only view where possible). */
  data() {
    if (this._data) return this._data;
    this._data = this.readData();
    return this._data;
  }
  readData() {
    const h = this.hive;
    const size = this.size;
    if (size === 0) return new Uint8Array(0);
    if (this.inline) {
      const d = BASE_BLOCK_SIZE + this.offset + 4;
      return h.r.slice(d + 8, Math.min(size, 4));
    }
    const c = h.cell(this.dataOffset);
    if (!c) {
      this.dataNote = "Data cell offset is invalid";
      return new Uint8Array(0);
    }
    if (this.deleted && c.allocated) {
      this.dataNote = "Data cell is in use again; data may belong to another value";
    }
    const bigDataPossible = h.base.minor > 3 && size > BIG_DATA_SEGMENT;
    if (bigDataPossible && h.r.ascii(c.data, 2) === "db") {
      return h.readBigData(c, size, this);
    }
    if (size > c.dataSize) {
      this.dataNote = `Data truncated: cell holds ${c.dataSize} of ${size} bytes`;
      return h.r.slice(c.data, c.dataSize);
    }
    return h.r.slice(c.data, size);
  }
};
var Hive = class {
  /**
   * @param wholeFile read hbins up to the end of the file instead of stopping
   * where the header says the hive ends. Used only to look for leftover
   * data past that point; the bytes are never changed.
   */
  constructor(bytes, wholeFile = false) {
    this.wholeFile = wholeFile;
    this.r = new ByteReader(bytes);
    this.base = parseBaseBlock(this.r);
    if (!this.base.signatureOk) throw new Error('Not a registry hive (missing "regf" signature)');
  }
  r;
  base;
  warnings = [];
  keyCache = /* @__PURE__ */ new Map();
  valueCache = /* @__PURE__ */ new Map();
  warn(msg) {
    if (this.warnings.length < 500) this.warnings.push(msg);
  }
  /** End of the hive bins the header declares (the live hive). */
  get declaredEnd() {
    return Math.min(this.r.length, BASE_BLOCK_SIZE + this.base.hbinsSize);
  }
  /** End of hive bins data in the file. */
  get dataEnd() {
    if (this.wholeFile) return this.r.length;
    return Math.min(this.r.length, BASE_BLOCK_SIZE + this.base.hbinsSize);
  }
  cell(rel) {
    if (rel === NO_OFFSET) return null;
    const abs = BASE_BLOCK_SIZE + rel;
    if (rel % 8 !== 0 || !this.r.inBounds(abs, 8) || abs >= this.dataEnd) return null;
    const raw = this.r.i32(abs);
    const size = Math.abs(raw);
    if (size < 8 || !this.r.inBounds(abs, size)) return null;
    return { abs, rel, size, allocated: raw < 0, data: abs + 4, dataSize: size - 4 };
  }
  root() {
    const k = this.keyAt(this.base.rootOffset);
    if (!k) throw new Error("Root key could not be read");
    return k;
  }
  keyAt(rel, deleted = false) {
    const cached = this.keyCache.get(rel);
    if (cached !== void 0) return cached ?? void 0;
    let k = null;
    const c = this.cell(rel);
    if (c && c.dataSize >= 76 && this.r.ascii(c.data, 2) === "nk") {
      try {
        k = new RegKey(this, rel, deleted || !c.allocated);
      } catch {
        k = null;
      }
    }
    this.keyCache.set(rel, k);
    return k ?? void 0;
  }
  valueAt(rel, deleted = false) {
    const cached = this.valueCache.get(rel);
    if (cached !== void 0) return cached ?? void 0;
    let v = null;
    const c = this.cell(rel);
    if (c && c.dataSize >= 20 && this.r.ascii(c.data, 2) === "vk") {
      try {
        v = new RegValue(this, rel, deleted || !c.allocated);
      } catch {
        v = null;
      }
    }
    this.valueCache.set(rel, v);
    return v ?? void 0;
  }
  /** Follow an lf / lh / li / ri subkey list. */
  walkSubkeyList(rel, out2, depth) {
    if (depth > 8) return;
    const c = this.cell(rel);
    if (!c || c.dataSize < 4) return;
    const sig = this.r.ascii(c.data, 2);
    const count = this.r.u16(c.data + 2);
    const base = c.data + 4;
    const push = (off) => {
      const k = this.keyAt(off);
      if (k) out2.push(k);
      else this.warn(`Subkey list at ${rel} points to an invalid key cell`);
    };
    if (sig === "lf" || sig === "lh") {
      const n = Math.min(count, Math.floor((c.dataSize - 4) / 8));
      for (let i = 0; i < n; i++) push(this.r.u32(base + i * 8));
    } else if (sig === "li") {
      const n = Math.min(count, Math.floor((c.dataSize - 4) / 4));
      for (let i = 0; i < n; i++) push(this.r.u32(base + i * 4));
    } else if (sig === "ri") {
      const n = Math.min(count, Math.floor((c.dataSize - 4) / 4));
      for (let i = 0; i < n; i++) this.walkSubkeyList(this.r.u32(base + i * 4), out2, depth + 1);
    } else {
      this.warn(`Unknown subkey list signature "${sig}" at ${rel}`);
    }
  }
  /** Assemble a value stored as big data ("db" cell with segment list). */
  readBigData(dbCell, size, v) {
    const segCount = this.r.u16(dbCell.data + 2);
    const listOff = this.r.u32(dbCell.data + 4);
    const list = this.cell(listOff);
    const out2 = new Uint8Array(size);
    let pos = 0;
    if (!list) {
      v.dataNote = "Big data segment list is invalid";
      return out2.subarray(0, 0);
    }
    for (let i = 0; i < segCount && pos < size; i++) {
      if ((i + 1) * 4 > list.dataSize) break;
      const seg = this.cell(this.r.u32(list.data + i * 4));
      if (!seg) {
        v.dataNote = `Big data segment ${i} is invalid`;
        break;
      }
      const take = Math.min(BIG_DATA_SEGMENT, size - pos, seg.dataSize);
      out2.set(this.r.slice(seg.data, take), pos);
      pos += take;
    }
    if (pos < size && !v.dataNote) v.dataNote = `Big data truncated: ${pos} of ${size} bytes`;
    return out2.subarray(0, pos);
  }
  /** Look up a key by path below the root, case-insensitive. */
  get(path) {
    let k = this.root();
    if (!path) return k;
    for (const part of path.split("\\")) {
      if (!part) continue;
      k = k.subkey(part);
      if (!k) return void 0;
    }
    return k;
  }
  /** Iterate hbins and their cells. */
  *cells() {
    let hb = BASE_BLOCK_SIZE;
    const end = this.dataEnd;
    while (hb + 32 <= end) {
      if (this.r.ascii(hb, 4) !== "hbin") {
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
          hbin: hb
        };
        p += size;
      }
      hb = hbEnd;
    }
  }
};

// src/plugins/registry/marvin.ts
var LOG_SEED = 0x82ef4d887a4e55c5n;
function rotl(x, n) {
  return (x << n | x >>> 32 - n) >>> 0;
}
function marvin32(data, seed = LOG_SEED) {
  let lo = Number(seed & 0xffffffffn) >>> 0;
  let hi = Number(seed >> 32n & 0xffffffffn) >>> 0;
  const mix = () => {
    hi = (hi ^ lo) >>> 0;
    lo = rotl(lo, 20);
    lo = lo + hi >>> 0;
    hi = rotl(hi, 9);
    hi = (hi ^ lo) >>> 0;
    lo = rotl(lo, 27);
    lo = lo + hi >>> 0;
    hi = rotl(hi, 19);
  };
  const v = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const len = data.length;
  let i = 0;
  for (; i + 4 <= len; i += 4) {
    lo = lo + v.getUint32(i, true) >>> 0;
    mix();
  }
  let final = 128;
  const rem = len - i;
  if (rem === 1) final = 32768 | data[i];
  else if (rem === 2) final = 8388608 | data[i] | data[i + 1] << 8;
  else if (rem === 3) final = (2147483648 | data[i] | data[i + 1] << 8 | data[i + 2] << 16) >>> 0;
  lo = lo + final >>> 0;
  mix();
  mix();
  return BigInt(hi) << 32n | BigInt(lo);
}

// src/plugins/registry/txlog.ts
function align(n, a) {
  return Math.ceil(n / a) * a;
}
function readNewFormat(log, r, report) {
  const out2 = [];
  let off = 512;
  while (off + 40 <= r.length) {
    if (r.ascii(off, 4) !== "HvLE") break;
    report.entries += 1;
    const size = r.u32(off + 4);
    if (size < 40 || size % 512 !== 0 || off + size > r.length) {
      report.note = `Entry at ${off} has an invalid size; later entries ignored`;
      break;
    }
    const seq = r.u32(off + 12);
    const hbinsSize = r.u32(off + 16);
    const pageCount = r.u32(off + 20);
    const hash1 = r.u64(off + 24);
    const hash2 = r.u64(off + 32);
    if (marvin32(r.slice(off, 32)) !== hash2 || marvin32(r.slice(off + 40, size - 40)) !== hash1) {
      report.note = `Entry with sequence ${seq} failed its hash check; it and later entries are ignored`;
      break;
    }
    const pages = [];
    let src = off + 40 + pageCount * 8;
    let ok = true;
    for (let i = 0; i < pageCount; i++) {
      const pOff = r.u32(off + 40 + i * 8);
      const pSize = r.u32(off + 44 + i * 8);
      if (src + pSize > off + size) {
        ok = false;
        break;
      }
      pages.push({ offset: pOff, size: pSize, src });
      src += pSize;
    }
    if (!ok) {
      report.note = `Entry with sequence ${seq} references pages outside itself; ignored`;
      break;
    }
    report.validEntries += 1;
    out2.push({ log: log.name, seq, hbinsSize, pages, bytes: log.bytes });
    off += size;
  }
  return out2;
}
function readOldFormat(log, r, base, report) {
  const hbinsSize = base.hbinsSize;
  const bitmapLen = Math.floor(hbinsSize / 4096);
  if (!r.inBounds(516, bitmapLen)) {
    report.note = "Dirty vector is truncated";
    return [];
  }
  const pages = [];
  let src = align(512 + 4 + bitmapLen, 512);
  for (let bit = 0; bit < bitmapLen * 8; bit++) {
    if (r.u8(516 + (bit >> 3)) >> (bit & 7) & 1) {
      if (src + 512 > r.length) {
        report.note = "Dirty pages are truncated";
        break;
      }
      pages.push({ offset: bit * 512, size: 512, src });
      src += 512;
    }
  }
  report.entries = 1;
  report.validEntries = pages.length ? 1 : 0;
  return pages.length ? [{ log: log.name, seq: base.primarySeq, hbinsSize, pages, bytes: log.bytes }] : [];
}
function applyTransactionLogs(hiveBytes, logs) {
  const result = {
    applied: false,
    entriesApplied: 0,
    pagesApplied: 0,
    logsUsed: [],
    reports: [],
    messages: []
  };
  const hr = new ByteReader(hiveBytes);
  const hiveBase = parseBaseBlock(hr);
  const newEntries = [];
  const oldEntries = [];
  let fallbackBase;
  for (const log of logs) {
    const r = new ByteReader(log.bytes);
    const report = { name: log.name, format: "invalid", entries: 0, validEntries: 0, note: "" };
    result.reports.push(report);
    if (log.bytes.length === 0) {
      report.format = "empty";
      report.note = "Log file is empty";
      continue;
    }
    if (log.bytes.length < 512 + 4) {
      report.note = "Log file is too small";
      continue;
    }
    const base = parseBaseBlock(r);
    report.baseSeq = base.primarySeq;
    if (!base.signatureOk || !base.checksumOk) {
      report.note = "Log base block is invalid";
      continue;
    }
    if (!fallbackBase || base.primarySeq > fallbackBase.base.primarySeq) fallbackBase = { log, base };
    const magic = r.ascii(512, 4);
    if (magic === "HvLE") {
      report.format = "new";
      newEntries.push(...readNewFormat(log, r, report));
    } else if (magic === "DIRT") {
      report.format = "old";
      oldEntries.push(...readOldFormat(log, r, base, report));
    } else {
      report.format = "empty";
      report.note = "Log holds no entries";
    }
    if (!report.note) report.note = `${report.validEntries} valid entr${report.validEntries === 1 ? "y" : "ies"}`;
  }
  if (!hiveBase.dirty) {
    result.messages.push("Hive is not dirty (sequence numbers match); transaction logs are not needed.");
    return result;
  }
  let baseSource = hiveBytes.subarray(0, 512);
  let startSeq = hiveBase.secondarySeq;
  if (!hiveBase.checksumOk) {
    if (!fallbackBase) {
      result.messages.push("Hive base block is damaged and no log has a valid base block.");
      return result;
    }
    baseSource = fallbackBase.log.bytes.subarray(0, 512);
    startSeq = fallbackBase.base.secondarySeq;
    result.messages.push(`Hive base block is damaged; using the base block from ${fallbackBase.log.name}.`);
  }
  let plan = [];
  if (newEntries.length) {
    const bySeq = /* @__PURE__ */ new Map();
    for (const e of newEntries) if (e.seq >= startSeq) bySeq.set(e.seq, e);
    const seqs = [...bySeq.keys()].sort((a, b) => a - b);
    if (seqs.length) {
      let expect = seqs[0];
      if (expect !== startSeq) {
        result.messages.push(`First log entry has sequence ${expect}; hive expects ${startSeq}. Applying from ${expect}.`);
      }
      for (const s of seqs) {
        if (s !== expect) {
          result.messages.push(`Gap in log sequence after ${expect - 1}; later entries are not applied.`);
          break;
        }
        plan.push(bySeq.get(s));
        expect += 1;
      }
    }
  } else if (oldEntries.length) {
    plan = oldEntries.filter((e) => e.seq >= startSeq).slice(-1);
  }
  if (!plan.length) {
    result.messages.push("Hive is dirty, but the logs hold no entries newer than the hive.");
    return result;
  }
  const finalSize = BASE_BLOCK_SIZE + plan[plan.length - 1].hbinsSize;
  const maxNeeded = Math.max(
    finalSize,
    ...plan.flatMap((e) => e.pages.map((p) => BASE_BLOCK_SIZE + p.offset + p.size))
  );
  const out2 = new Uint8Array(Math.max(hiveBytes.length, maxNeeded));
  out2.set(hiveBytes);
  out2.set(baseSource, 0);
  const used = /* @__PURE__ */ new Set();
  for (const e of plan) {
    for (const p of e.pages) {
      out2.set(e.bytes.subarray(p.src, p.src + p.size), BASE_BLOCK_SIZE + p.offset);
      result.pagesApplied += 1;
    }
    result.entriesApplied += 1;
    used.add(e.log);
  }
  const last = plan[plan.length - 1];
  const v = new DataView(out2.buffer, out2.byteOffset, out2.byteLength);
  const newSeq = last.seq + 1 >>> 0;
  v.setUint32(4, newSeq, true);
  v.setUint32(8, newSeq, true);
  v.setUint32(40, last.hbinsSize, true);
  v.setUint32(508, baseBlockChecksum(new ByteReader(out2)), true);
  result.bytes = out2.subarray(0, Math.max(finalSize, BASE_BLOCK_SIZE));
  result.applied = true;
  result.logsUsed = [...used];
  result.messages.push(
    `Applied ${result.entriesApplied} log entr${result.entriesApplied === 1 ? "y" : "ies"} (${result.pagesApplied} pages) from ${result.logsUsed.join(", ")} to an in-memory copy.`
  );
  return result;
}

// src/plugins/registry/deleted.ts
function plausibleNk(h, p, regionEnd) {
  const r = h.r;
  const size = Math.abs(r.i32(p));
  if (size < 80 || size % 8 !== 0 || p + size > regionEnd) return false;
  const d = p + 4;
  const nameLen = r.u16(d + 72);
  if (nameLen === 0 || nameLen > 512 || 76 + nameLen > size - 4) return false;
  const flags = r.u16(d + 2);
  if (flags & 64512) return false;
  const ft2 = r.u64(d + 4);
  return ft2 > 0x0172e4fb2e2b0000n && ft2 < 0x0274bb2b63c58000n;
}
function plausibleVk(h, p, regionEnd) {
  const r = h.r;
  const size = Math.abs(r.i32(p));
  if (size < 24 || size % 8 !== 0 || p + size > regionEnd) return false;
  const d = p + 4;
  const nameLen = r.u16(d + 2);
  if (20 + nameLen > size - 4) return false;
  const flags = r.u16(d + 16);
  return (flags & 65534) === 0;
}
function scanDeleted(h) {
  const keys = [];
  const values = [];
  for (const c of h.cells()) {
    if (c.allocated) continue;
    const end = c.abs + c.size;
    for (let p = c.abs; p + 8 <= end; p += 8) {
      const sig = h.r.ascii(p + 4, 2);
      if (sig === "nk" && plausibleNk(h, p, end)) {
        const k = h.keyAt(p - BASE_BLOCK_SIZE, true);
        if (k) keys.push(k);
      } else if (sig === "vk" && plausibleVk(h, p, end)) {
        const v = h.valueAt(p - BASE_BLOCK_SIZE, true);
        if (v) values.push(v);
      }
    }
  }
  const claimed = /* @__PURE__ */ new Set();
  for (const k of keys) for (const v of k.values()) claimed.add(v.offset);
  return { keys, orphanValues: values.filter((v) => !claimed.has(v.offset)) };
}

// src/plugins/registry/detect.ts
var BY_NAME = [
  [/^ntuser\.dat$/i, "NTUSER"],
  [/^usrclass\.dat$/i, "USRCLASS"],
  [/^amcache\.hve$/i, "AMCACHE"],
  [/^sam$/i, "SAM"],
  [/^system$/i, "SYSTEM"],
  [/^software$/i, "SOFTWARE"],
  [/^security$/i, "SECURITY"],
  [/^default$/i, "DEFAULT"]
];
function detectHiveKind(fileName, hive) {
  for (const [re, kind] of BY_NAME) if (re.test(fileName)) return kind;
  const embedded = hive.base.fileName.split("\\").pop() || "";
  for (const [re, kind] of BY_NAME) if (re.test(embedded)) return kind;
  try {
    const root = hive.root();
    const has = (n) => !!root.subkey(n);
    if (has("Select") && (has("ControlSet001") || has("ControlSet002"))) return "SYSTEM";
    if (has("SAM") && hive.get("SAM\\Domains")) return "SAM";
    if (has("Policy") && has("RXACT")) return "SECURITY";
    if (has("Microsoft") && has("Classes")) return "SOFTWARE";
    if (has("Software") && (has("Environment") || has("Control Panel"))) return "NTUSER";
    if (has("Root") && hive.get("Root\\InventoryApplicationFile")) return "AMCACHE";
  } catch {
  }
  return "OTHER";
}

// src/plugins/registry/values.ts
var REG_TYPES = {
  0: "REG_NONE",
  1: "REG_SZ",
  2: "REG_EXPAND_SZ",
  3: "REG_BINARY",
  4: "REG_DWORD",
  5: "REG_DWORD_BIG_ENDIAN",
  6: "REG_LINK",
  7: "REG_MULTI_SZ",
  8: "REG_RESOURCE_LIST",
  9: "REG_FULL_RESOURCE_DESCRIPTOR",
  10: "REG_RESOURCE_REQUIREMENTS_LIST",
  11: "REG_QWORD"
};
var DEVPROP_TYPES = {
  2: "DEVPROP_TYPE_SBYTE",
  3: "DEVPROP_TYPE_BYTE",
  4: "DEVPROP_TYPE_INT16",
  5: "DEVPROP_TYPE_UINT16",
  6: "DEVPROP_TYPE_INT32",
  7: "DEVPROP_TYPE_UINT32",
  8: "DEVPROP_TYPE_INT64",
  9: "DEVPROP_TYPE_UINT64",
  13: "DEVPROP_TYPE_GUID",
  16: "DEVPROP_TYPE_FILETIME",
  17: "DEVPROP_TYPE_BOOLEAN",
  18: "DEVPROP_TYPE_STRING",
  8210: "DEVPROP_TYPE_STRING_LIST",
  4099: "DEVPROP_TYPE_BINARY"
};
function typeName(type) {
  if (REG_TYPES[type]) return REG_TYPES[type];
  if ((type & 4294901760) >>> 0 === 4294901760) {
    const d = DEVPROP_TYPES[type & 65535];
    return d ? `${d} (0x${(type >>> 0).toString(16).toUpperCase()})` : `0x${(type >>> 0).toString(16).toUpperCase()}`;
  }
  return `0x${(type >>> 0).toString(16).toUpperCase().padStart(8, "0")}`;
}
function regString(b) {
  return utf16(b).replace(/\u0000+$/, "");
}
function regMultiString(b) {
  const s = utf16(b);
  const parts = s.split("\0");
  while (parts.length && parts[parts.length - 1] === "") parts.pop();
  return parts;
}
function dv(b) {
  return new DataView(b.buffer, b.byteOffset, b.byteLength);
}
function decodeValue(type, b) {
  const devType = (type & 4294901760) >>> 0 === 4294901760 ? type & 65535 : -1;
  switch (type) {
    case 1:
    case 2:
    case 6: {
      const s = regString(b);
      return { display: s, full: s };
    }
    case 7: {
      const parts = regMultiString(b);
      return { display: parts.join(" | "), full: parts.join("\n") };
    }
    case 4:
      if (b.length >= 4) {
        const n = dv(b).getUint32(0, true);
        return { display: `0x${n.toString(16).toUpperCase().padStart(8, "0")} (${n})`, full: `${n}` };
      }
      break;
    case 5:
      if (b.length >= 4) {
        const n = dv(b).getUint32(0, false);
        return { display: `0x${n.toString(16).toUpperCase().padStart(8, "0")} (${n})`, full: `${n}` };
      }
      break;
    case 11:
      if (b.length >= 8) {
        const n = dv(b).getBigUint64(0, true);
        return { display: `0x${n.toString(16).toUpperCase().padStart(16, "0")} (${n})`, full: `${n}` };
      }
      break;
  }
  if (devType === 16 && b.length >= 8) {
    const t = filetimeToString(filetimeFromBytes(b));
    return { display: t || "(zero)", full: t };
  }
  if (devType === 18) {
    const s = regString(b);
    return { display: s, full: s };
  }
  if (devType === 8210) {
    const parts = regMultiString(b);
    return { display: parts.join(" | "), full: parts.join("\n") };
  }
  if (devType === 7 && b.length >= 4) {
    const n = dv(b).getUint32(0, true);
    return { display: `${n}`, full: `${n}` };
  }
  return { display: hex(b, 48), full: hex(b) };
}

// src/plugins/registry/bookmarks/util.ts
function str(k, name) {
  const v = k?.value(name);
  if (!v) return "";
  if (v.type === 7) return regMultiString(v.data()).join(", ");
  if (v.type === 1 || v.type === 2) return regString(v.data());
  return decodeValue(v.type, v.data()).display;
}
function num(k, name) {
  const v = k?.value(name);
  if (!v) return void 0;
  const d = v.data();
  if (d.length >= 4 && (v.type === 4 || v.type === 3 || v.type === 0 || d.length === 4)) {
    return new DataView(d.buffer, d.byteOffset, 4).getUint32(0, true);
  }
  if (v.type === 1) {
    const n = parseInt(regString(d), 10);
    return isNaN(n) ? void 0 : n;
  }
  return void 0;
}
function filetimeValue(v) {
  if (!v) return "";
  const d = v.data();
  return d.length >= 8 ? filetimeToString(filetimeFromBytes(d)) : "";
}
function lastWrite(k) {
  return k ? filetimeToString(k.lastWritten) : "";
}
function currentControlSet(h) {
  const sel = h.get("Select");
  const n = num(sel, "Current") ?? num(sel, "Default") ?? 1;
  const name = `ControlSet${String(n).padStart(3, "0")}`;
  return h.get(name) ? name : "ControlSet001";
}
function textDateTz(s) {
  const t = s.trim();
  if (!t) return void 0;
  if (/T\d{2}:\d{2}(:\d{2}(\.\d+)?)?Z$/i.test(t)) return "utc";
  if (/T\d{2}:\d{2}(:\d{2}(\.\d+)?)?[+-]\d{2}:\d{2}$/.test(t)) return "offset";
  return "none";
}
function row(ctx, key, rowKey, cells, valueName) {
  const r = {
    key: rowKey,
    cells,
    goto: { artifactId: ctx.artifactId, nodeId: ctx.nodeId(key), rowKey: valueName }
  };
  if (valueName !== void 0) {
    const v = key.value(valueName);
    if (v) r.bytes = v.data();
  }
  return r;
}
function table(title, columns, rows, notes = [], subtitle) {
  return { title, columns, rows, notes, subtitle };
}
function notFound(title, path) {
  return { title, columns: [{ key: "msg", label: "Result" }], rows: [], notes: [`Key not found in this hive: ${path}`] };
}
function mruListEx(k) {
  const v = k.value("MRUListEx");
  if (!v) return [];
  const d = v.data();
  const view = new DataView(d.buffer, d.byteOffset, d.byteLength);
  const out2 = [];
  for (let i = 0; i + 4 <= d.length; i += 4) {
    const n = view.getUint32(i, true);
    if (n === 4294967295) break;
    out2.push(n);
  }
  return out2;
}
function propertyTable(ctx, title, key, names, notes = []) {
  const rows = [];
  for (const [valueName, label] of names) {
    const v = key.value(valueName);
    if (!v) continue;
    rows.push(row(ctx, key, valueName, { property: label, value: decodeValue(v.type, v.data()).full.split("\n").join(", ") }, valueName));
  }
  return table(
    title,
    [
      { key: "property", label: "Property" },
      { key: "value", label: "Value", mono: true }
    ],
    rows,
    notes,
    `${key.path} \xB7 last write ${lastWrite(key)}`
  );
}
function col(key, label, mono = false) {
  return mono ? { key, label, mono } : { key, label };
}
function qwordTime(k, name) {
  return filetimeValue(k?.value(name));
}
function splitTime(k, low, high) {
  const lo = num(k, low);
  const hi = num(k, high);
  if (lo === void 0 || hi === void 0) return "";
  return filetimeToString(BigInt(hi >>> 0) << 32n | BigInt(lo >>> 0));
}
function systemTime(d, o = 0) {
  if (d.length < o + 16) return "";
  const v = new DataView(d.buffer, d.byteOffset + o, 16);
  const [y, mo, , day, hh, mi, ss, ms] = [0, 2, 4, 6, 8, 10, 12, 14].map((i) => v.getUint16(i, true));
  if (!y || mo < 1 || mo > 12 || day < 1 || day > 31 || hh > 23 || mi > 59 || ss > 59 || ms > 999) return "";
  const p = (n, w = 2) => String(n).padStart(w, "0");
  return `${p(y, 4)}-${p(mo)}-${p(day)} ${p(hh)}:${p(mi)}:${p(ss)}.${p(ms, 3)}`;
}
function u32(d, o) {
  return d.length >= o + 4 ? new DataView(d.buffer, d.byteOffset + o, 4).getUint32(0, true) : 0;
}
function u16(d, o) {
  return d.length >= o + 2 ? new DataView(d.buffer, d.byteOffset + o, 2).getUint16(0, true) : 0;
}
function utf16Strings(d, min = 4) {
  const out2 = [];
  for (const start of [0, 1]) {
    let cur = "";
    for (let i = start; i + 1 < d.length; i += 2) {
      const c = d[i] | d[i + 1] << 8;
      if (c >= 32 && c < 55296 && c !== 65534 && c !== 65535) cur += String.fromCharCode(c);
      else {
        if (cur.length >= min) out2.push(cur);
        cur = "";
      }
    }
    if (cur.length >= min) out2.push(cur);
  }
  return out2;
}
function controlSets(h) {
  const cur = currentControlSet(h);
  const all = h.root().subkeys().map((k) => k.name).filter((n) => /^ControlSet\d{3}$/i.test(n));
  return [cur, ...all.filter((n) => n !== cur)];
}
function mruList(k) {
  const s = str(k, "MRUList");
  return s ? s.split("") : [];
}
function yesNo(n) {
  return n === void 0 ? "" : n ? "Yes" : "No";
}

// src/plugins/registry/bookmarks/ntuser.ts
var EXPLORER = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer";
var KNOWN_FOLDERS = {
  "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": "%SystemRoot%\\System32",
  "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}": "%SystemRoot%\\SysWOW64",
  "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": "%SystemRoot%",
  "{6D809377-6AF0-444B-8957-A3773F02200E}": "%ProgramFiles%",
  "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": "%ProgramFiles(x86)%",
  "{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}": "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs",
  "{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}": "%AppData%\\Microsoft\\Windows\\Start Menu\\Programs",
  "{9E3995AB-1F9C-4F13-B827-48B24B6C7174}": "%AppData%\\Microsoft\\Internet Explorer\\Quick Launch\\User Pinned",
  "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}": "%UserProfile%\\Desktop",
  "{374DE290-123F-4565-9164-39C4925E467B}": "%UserProfile%\\Downloads",
  "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}": "%UserProfile%\\Documents"
};
var USERASSIST_GUIDS = {
  "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}": "Executables",
  "{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}": "Shortcuts",
  "{75048700-EF1F-11D0-9888-006097DEACF9}": "Active Desktop (XP)",
  "{5E6AB780-7743-11CF-A12B-00AA004AE837}": "Internet toolbar (XP)"
};
function rot13(s) {
  return s.replace(/[a-zA-Z]/g, (c) => {
    const base = c <= "Z" ? 65 : 97;
    return String.fromCharCode((c.charCodeAt(0) - base + 13) % 26 + base);
  });
}
function expandKnownFolder(p) {
  const m = /^\{[0-9A-F-]{36}\}/i.exec(p);
  if (!m) return p;
  const f = KNOWN_FOLDERS[m[0].toUpperCase()];
  return f ? f + p.slice(m[0].length) : p;
}
function recentDocsRows(ctx, k, group, rows) {
  const order = mruListEx(k);
  const ordered = order.length ? order.map((n) => k.value(String(n))).filter((v) => !!v) : k.values().filter((v) => /^\d+$/.test(v.name));
  ordered.forEach((v, i) => {
    const name = utf16z(v.data());
    rows.push(
      row(ctx, k, `${k.offset}:${v.name}`, {
        group,
        order: String(i),
        name,
        value: v.name,
        lastWrite: i === 0 ? lastWrite(k) : ""
      }, v.name)
    );
  });
}
var recentDocs = {
  id: "ntuser.recentdocs",
  section: "Files and folders",
  group: "NTUSER",
  label: "RecentDocs",
  description: "Files and folders recently opened through Explorer, newest first.",
  run(ctx) {
    const path = `${EXPLORER}\\RecentDocs`;
    const k = ctx.hive.get(path);
    if (!k) return notFound("RecentDocs", path);
    const rows = [];
    recentDocsRows(ctx, k, "(all)", rows);
    for (const sk of k.subkeys()) recentDocsRows(ctx, sk, sk.name, rows);
    return table(
      "RecentDocs",
      [
        { key: "group", label: "Extension" },
        { key: "order", label: "MRU order" },
        { key: "name", label: "Name" },
        { key: "value", label: "Value" },
        { key: "lastWrite", label: "Key last write (UTC)", mono: true }
      ],
      rows,
      ["Order comes from MRUListEx (0 = most recent). The key last-write time applies to the order-0 entry only."],
      path
    );
  }
};
function userAssistSettingNotes(ctx) {
  const notes = [];
  const settings = ctx.hive.get(`${EXPLORER}\\UserAssist\\Settings`);
  const pol = ctx.hive.get("Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer");
  const val = (k, n) => {
    const v = k?.value(n);
    if (!v) return void 0;
    const d = v.data();
    return d.length >= 4 ? new DataView(d.buffer, d.byteOffset, 4).getUint32(0, true) : void 0;
  };
  const noLog = val(settings, "NoLog");
  const noEnc = val(settings, "NoEncrypt");
  const noInst = val(pol, "NoInstrumentation");
  if (noLog !== void 0) notes.push(`UserAssist\\Settings NoLog = ${noLog}. When it is 1, UserAssist recording is turned off, so missing entries may be due to this setting rather than deletion (Ch. 4). Settings key last write (UTC) ${lastWrite(settings)}.`);
  if (noEnc !== void 0) notes.push(`UserAssist\\Settings NoEncrypt = ${noEnc}. When it is 1, new entries are stored without ROT13, so their names will look scrambled here; the raw value name is in the tree (Ch. 4).`);
  if (noInst !== void 0) notes.push(`Policies\\Explorer NoInstrumentation = ${noInst}. When it is 1, Windows does not remember programs run, paths followed or documents used (MS KB 292504, Ch. 4). Key last write (UTC) ${lastWrite(pol)}.`);
  return notes;
}
var userAssist = {
  id: "ntuser.userassist",
  section: "Execution",
  group: "NTUSER",
  label: "UserAssist",
  description: "Programs launched from the Explorer shell, with run counts and last run time.",
  run(ctx) {
    const path = `${EXPLORER}\\UserAssist`;
    const k = ctx.hive.get(path);
    if (!k) return notFound("UserAssist", path);
    const rows = [];
    for (const g of k.subkeys()) {
      const count = g.subkey("Count");
      if (!count) continue;
      const kind = USERASSIST_GUIDS[g.name.toUpperCase()] || g.name;
      for (const v of count.values()) {
        const decoded = rot13(v.name);
        if (decoded.startsWith("UEME_CTL")) continue;
        const d = v.data();
        const dv2 = new DataView(d.buffer, d.byteOffset, d.byteLength);
        let runs = "", focusCount = "", focusTime = "", last = "";
        if (d.length >= 72) {
          runs = String(dv2.getUint32(4, true));
          focusCount = String(dv2.getUint32(8, true));
          const ms = dv2.getUint32(12, true);
          focusTime = `${Math.floor(ms / 36e5)}h ${Math.floor(ms % 36e5 / 6e4)}m ${Math.floor(ms % 6e4 / 1e3)}s`;
          last = filetimeToString(filetimeFromBytes(d, 60));
        } else if (d.length >= 16) {
          runs = String(dv2.getUint32(4, true));
          last = filetimeToString(filetimeFromBytes(d, 8));
        }
        rows.push(
          row(ctx, count, `${count.offset}:${v.name}`, {
            kind,
            program: expandKnownFolder(decoded),
            runs,
            focusCount,
            focusTime,
            lastRun: last
          }, v.name)
        );
      }
    }
    rows.sort((a, b) => (b.cells.lastRun || "").localeCompare(a.cells.lastRun || ""));
    return table(
      "UserAssist",
      [
        { key: "kind", label: "Type" },
        { key: "program", label: "Program" },
        { key: "runs", label: "Run count" },
        { key: "focusCount", label: "Focus count" },
        { key: "focusTime", label: "Focus time" },
        { key: "lastRun", label: "Last run (UTC)", mono: true }
      ],
      rows,
      [
        "Value names are ROT13-decoded. Known folder GUIDs are shown as their usual paths.",
        "Run count is the number exactly as stored. In the older 16-byte format (XP/Vista) the counter is commonly read as stored minus 5; that adjustment is not applied here.",
        ...userAssistSettingNotes(ctx)
      ],
      path
    );
  }
};
function simpleList(id, label, sub, description) {
  return {
    id,
    group: "NTUSER",
    section: "Files and folders",
    label,
    description,
    run(ctx) {
      const path = `${EXPLORER}\\${sub}`;
      const k = ctx.hive.get(path);
      if (!k) return notFound(label, path);
      const rows = [];
      const order = mruListEx(k);
      if (order.length) {
        order.forEach((n, i) => {
          const v = k.value(String(n));
          if (v) rows.push(row(ctx, k, v.name, { order: String(i), value: v.name, entry: utf16z(v.data()) }, v.name));
        });
      } else {
        const vals = k.values().filter((v) => v.type === 1 || v.type === 2);
        vals.sort((a, b) => (parseInt(a.name.replace(/\D/g, ""), 10) || 0) - (parseInt(b.name.replace(/\D/g, ""), 10) || 0));
        vals.forEach((v, i) => rows.push(row(ctx, k, v.name, { order: String(i), value: v.name, entry: regString(v.data()) }, v.name)));
      }
      return table(
        label,
        [
          { key: "order", label: "Order" },
          { key: "value", label: "Value" },
          { key: "entry", label: "Entry" }
        ],
        rows,
        [`Key last write (UTC) ${lastWrite(k)}: the time the most recent entry was added.`],
        path
      );
    }
  };
}
function runKeyRows(ctx, paths) {
  const rows = [];
  const found = [];
  for (const p of paths) {
    const k = ctx.hive.get(p);
    if (!k) continue;
    found.push(p);
    for (const v of k.values()) {
      rows.push(
        row(ctx, k, `${k.offset}:${v.name}`, {
          key: p,
          name: v.name || "(default)",
          command: decodeValue(v.type, v.data()).display,
          lastWrite: lastWrite(k)
        }, v.name)
      );
    }
  }
  return { rows, found };
}
function runNotes(rows, found) {
  if (!found.length) return ["No Run keys found in this hive."];
  const notes = ['RunOnce values are deleted after they run. A RunOnce value whose name starts with "!" is kept, so it runs at every logon like a Run value (Ch. 4).'];
  if (rows.some((r) => /RunOnce$/i.test(r.cells.key) && r.cells.name.startsWith("!"))) notes.push('At least one RunOnce value here starts with "!".');
  return notes;
}
var RUN_COLUMNS = [
  { key: "key", label: "Key" },
  { key: "name", label: "Name" },
  { key: "command", label: "Command", mono: true },
  { key: "lastWrite", label: "Key last write (UTC)", mono: true }
];
var runKeys = {
  id: "ntuser.run",
  section: "Persistence",
  group: "NTUSER",
  label: "Run keys",
  description: "Programs set to start when this user logs on.",
  run(ctx) {
    const base = "Software\\Microsoft\\Windows\\CurrentVersion";
    const { rows, found } = runKeyRows(ctx, [
      `${base}\\Run`,
      `${base}\\RunOnce`,
      `${base}\\Policies\\Explorer\\Run`,
      `Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run`
    ]);
    return table("Run keys (user)", RUN_COLUMNS, rows, runNotes(rows, found));
  }
};
var NTUSER_BOOKMARKS = [
  recentDocs,
  userAssist,
  simpleList("ntuser.typedpaths", "TypedPaths", "TypedPaths", "Paths typed into the Explorer address bar."),
  simpleList("ntuser.wordwheel", "WordWheelQuery", "WordWheelQuery", "Searches typed into Explorer search, newest first."),
  runKeys
];

// src/plugins/registry/bookmarks/system.ts
var DEVPROPS = "{83da6326-97a6-4088-9453-a1923f573b29}";
function deviceTimes(dev) {
  const props = dev.subkey("Properties")?.subkey(DEVPROPS);
  const t = (id) => filetimeValue(props?.subkey(id)?.value(""));
  return { firstInstall: t("0064"), installDate: t("0065"), lastArrival: t("0066"), lastRemoval: t("0067") };
}
function decodeMountedDevice(d) {
  if (d.length === 12) {
    const v = new DataView(d.buffer, d.byteOffset, 12);
    const sig = v.getUint32(0, true).toString(16).toUpperCase().padStart(8, "0");
    const off = v.getBigUint64(4, true);
    return { kind: "MBR disk", detail: `Disk signature ${sig}, partition offset ${off}` };
  }
  if (d.length === 24 && String.fromCharCode(...d.subarray(0, 8)) === "DMIO:ID:") {
    return { kind: "GPT partition", detail: `Partition GUID ${guidAt(d, 8)}` };
  }
  if (d.length === 16) {
    const ascii2 = String.fromCharCode(...d);
    const m = /^(TrueCrypt|VeraCrypt)Volume([A-Z])$/.exec(ascii2);
    if (m) return { kind: `${m[1]} volume`, detail: `"${ascii2}" (a ${m[1]} volume mounted as ${m[2]}:; where the container is stored is not recorded here)` };
  }
  const s = regString(d);
  if (/^[\\_?#\w&.{}-]{6,}/.test(s) && /[#\\]/.test(s)) return { kind: "Device path", detail: s };
  return { kind: "Binary", detail: hex(d, 32) };
}
function mountedMap(ctx) {
  const map = /* @__PURE__ */ new Map();
  const md = ctx.hive.get("MountedDevices");
  if (!md) return map;
  const add = (k, name) => map.set(k, [...map.get(k) || [], name]);
  for (const v of md.values()) {
    const s = regString(v.data());
    const name = v.name.replace(/^\\DosDevices\\/i, "").replace(/^\\\?\?\\/, "");
    const m = /USBSTOR#[^#]+#([^#]+)#/i.exec(s);
    if (m) add(`serial:${m[1].toUpperCase()}`, name);
    const p = /STORAGE#RemovableMedia#(.+?)&RM#/i.exec(s);
    if (p) add(`pip:${p[1].toUpperCase()}`, name);
  }
  return map;
}
function noArrivalNote(rows, what) {
  if (!rows.length || rows.some((r) => r.cells.lastArrival || r.cells.lastRemoval)) return [];
  return [
    `No device here has the last-connected or last-removed properties (0066 / 0067), which Windows 8 and later write, so those columns are empty. On older systems Windows Registry Forensics (ch. 3, citing Rob Lee's tests) uses key last-write times instead: on Windows 7 the USBSTOR device key, on Vista the Enum\\USB device key, as an approximate last connection. The ${what} key last write is in its own column.`
  ];
}
var usbstor = {
  id: "system.usbstor",
  section: "Devices",
  group: "SYSTEM",
  label: "USB storage (USBSTOR)",
  description: "USB mass-storage devices with first install, last connected and last removed times.",
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const path = `${ccs}\\Enum\\USBSTOR`;
    const k = ctx.hive.get(path);
    if (!k) return notFound("USB storage", path);
    const mounted = mountedMap(ctx);
    const rows = [];
    for (const cls of k.subkeys()) {
      const parts = {};
      for (const p of cls.name.split("&")) {
        const i = p.indexOf("_");
        if (i > 0) parts[p.slice(0, i).toLowerCase()] = p.slice(i + 1);
      }
      for (const dev of cls.subkeys()) {
        const t = deviceTimes(dev);
        const pip = str(dev, "ParentIdPrefix");
        const mountedAs = [...mounted.get(`serial:${dev.name.toUpperCase()}`) || [], ...pip ? mounted.get(`pip:${pip.toUpperCase()}`) || [] : []];
        rows.push(
          row(ctx, dev, `${dev.offset}`, {
            vendor: parts.ven || "",
            product: parts.prod || "",
            revision: parts.rev || "",
            serial: dev.name,
            friendly: str(dev, "FriendlyName"),
            pip,
            mounted: mountedAs.join(", "),
            firstInstall: t.firstInstall,
            lastArrival: t.lastArrival,
            lastRemoval: t.lastRemoval,
            lastWrite: lastWrite(dev)
          })
        );
      }
    }
    return table(
      "USB storage devices",
      [
        { key: "vendor", label: "Vendor" },
        { key: "product", label: "Product" },
        { key: "revision", label: "Rev" },
        { key: "serial", label: "Serial", mono: true },
        { key: "friendly", label: "Friendly name" },
        { key: "pip", label: "ParentIdPrefix", mono: true },
        { key: "mounted", label: "Mounted as" },
        { key: "firstInstall", label: "First install (UTC)", mono: true },
        { key: "lastArrival", label: "Last connected (UTC)", mono: true },
        { key: "lastRemoval", label: "Last removed (UTC)", mono: true },
        { key: "lastWrite", label: "Key last write (UTC)", mono: true }
      ],
      rows,
      [
        `Control set: ${ccs} (from Select\\Current).`,
        'A serial whose second character is "&" was made up by Windows because the device reported none.',
        "Times come from device properties 0064 (first install), 0066 (last arrival) and 0067 (last removal).",
        '"Mounted as" matches MountedDevices by serial, or by ParentIdPrefix for thumb drives. A drive letter is reused by the next device, so it shows only the last device mounted there.',
        ...noArrivalNote(rows, "USBSTOR device")
      ],
      path
    );
  }
};
var usb = {
  id: "system.usb",
  section: "Devices",
  group: "SYSTEM",
  label: "USB devices",
  description: "All USB devices (Enum\\USB) by vendor and product ID.",
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const path = `${ccs}\\Enum\\USB`;
    const k = ctx.hive.get(path);
    if (!k) return notFound("USB devices", path);
    const rows = [];
    for (const id of k.subkeys()) {
      const vid = /VID_([0-9A-F]{4})/i.exec(id.name)?.[1] || "";
      const pid = /PID_([0-9A-F]{4})/i.exec(id.name)?.[1] || "";
      for (const dev of id.subkeys()) {
        const t = deviceTimes(dev);
        const desc = str(dev, "DeviceDesc");
        const mfg = str(dev, "Mfg");
        rows.push(
          row(ctx, dev, `${dev.offset}`, {
            vid,
            pid,
            serial: dev.name,
            description: desc.includes(";") ? desc.split(";").pop() : desc,
            manufacturer: mfg.includes(";") ? mfg.split(";").pop() : mfg,
            service: str(dev, "Service"),
            firstInstall: t.firstInstall,
            lastArrival: t.lastArrival,
            lastRemoval: t.lastRemoval,
            lastWrite: lastWrite(dev)
          })
        );
      }
    }
    return table(
      "USB devices",
      [
        { key: "vid", label: "VID", mono: true },
        { key: "pid", label: "PID", mono: true },
        { key: "serial", label: "Serial / instance", mono: true },
        { key: "description", label: "Description" },
        { key: "manufacturer", label: "Manufacturer" },
        { key: "service", label: "Service" },
        { key: "firstInstall", label: "First install (UTC)", mono: true },
        { key: "lastArrival", label: "Last connected (UTC)", mono: true },
        { key: "lastRemoval", label: "Last removed (UTC)", mono: true },
        { key: "lastWrite", label: "Key last write (UTC)", mono: true }
      ],
      rows,
      [`Control set: ${ccs}.`, ...noArrivalNote(rows, "Enum\\USB device")],
      path
    );
  }
};
var mountedDevices = {
  id: "system.mounteddevices",
  section: "Devices",
  group: "SYSTEM",
  label: "MountedDevices",
  description: "Drive letters and volume GUIDs mapped to disks and devices.",
  run(ctx) {
    const k = ctx.hive.get("MountedDevices");
    if (!k) return notFound("MountedDevices", "MountedDevices");
    const rows = k.values().map((v) => {
      const d = decodeMountedDevice(v.data());
      return row(ctx, k, v.name, { name: v.name, kind: d.kind, detail: d.detail }, v.name);
    });
    return table(
      "MountedDevices",
      [
        { key: "name", label: "Mount point", mono: true },
        { key: "kind", label: "Data type" },
        { key: "detail", label: "Decoded", mono: true }
      ],
      rows,
      [`Key last write (UTC) ${lastWrite(k)}.`],
      "MountedDevices"
    );
  }
};
var computerName = {
  id: "system.computername",
  section: "System information",
  group: "SYSTEM",
  label: "Computer name",
  description: "The computer name and TCP/IP host name.",
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const rows = [];
    const cn = ctx.hive.get(`${ccs}\\Control\\ComputerName\\ComputerName`);
    if (cn?.value("ComputerName")) rows.push(row(ctx, cn, "cn", { property: "ComputerName", value: str(cn, "ComputerName"), source: cn.path }, "ComputerName"));
    const tcp = ctx.hive.get(`${ccs}\\Services\\Tcpip\\Parameters`);
    for (const n of ["Hostname", "Domain", "NV Hostname", "NV Domain"]) {
      if (tcp?.value(n)) rows.push(row(ctx, tcp, n, { property: n, value: str(tcp, n), source: tcp.path }, n));
    }
    return table(
      "Computer name",
      [
        { key: "property", label: "Property" },
        { key: "value", label: "Value" },
        { key: "source", label: "Key", mono: true }
      ],
      rows,
      [`Control set: ${ccs}.`]
    );
  }
};
var timeZone = {
  id: "system.timezone",
  section: "System information",
  group: "SYSTEM",
  label: "Time zone",
  description: "The configured time zone and its offsets from UTC.",
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const path = `${ccs}\\Control\\TimeZoneInformation`;
    const k = ctx.hive.get(path);
    if (!k) return notFound("Time zone", path);
    const t = propertyTable(ctx, "Time zone", k, [
      ["TimeZoneKeyName", "Time zone"],
      ["StandardName", "Standard name"],
      ["DaylightName", "Daylight name"],
      ["DynamicDaylightTimeDisabled", "Automatic DST disabled"]
    ]);
    for (const [n, label] of [["Bias", "Bias"], ["ActiveTimeBias", "Active bias"], ["StandardBias", "Standard bias"], ["DaylightBias", "Daylight bias"]]) {
      const raw = num(k, n);
      if (raw === void 0) continue;
      const minutes = raw | 0;
      const offset = -minutes;
      const sign = offset >= 0 ? "+" : "-";
      const abs = Math.abs(offset);
      t.rows.push(
        row(ctx, k, n, {
          property: label,
          value: `${minutes} minutes (UTC${sign}${String(Math.floor(abs / 60)).padStart(2, "0")}:${String(abs % 60).padStart(2, "0")})`
        }, n)
      );
    }
    t.notes = [`Control set: ${ccs}. Bias is minutes to add to local time to get UTC.`];
    return t;
  }
};
var network = {
  id: "system.network",
  section: "Network",
  group: "SYSTEM",
  label: "Network interfaces",
  description: "TCP/IP settings per network interface, including DHCP leases.",
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const path = `${ccs}\\Services\\Tcpip\\Parameters\\Interfaces`;
    const k = ctx.hive.get(path);
    if (!k) return notFound("Network interfaces", path);
    const netClass = ctx.hive.get(`${ccs}\\Control\\Network\\{4D36E972-E325-11CE-BFC1-08002BE10318}`);
    const rows = [];
    const add = (iface, guid, sub) => {
      const dhcp = num(iface, "EnableDHCP");
      const ip = str(iface, "DhcpIPAddress") || str(iface, "IPAddress");
      const name = str(netClass?.subkey(guid)?.subkey("Connection"), "Name");
      const lease = num(iface, "LeaseObtainedTime");
      const leaseEnd = num(iface, "LeaseTerminatesTime");
      rows.push(
        row(ctx, iface, `${iface.offset}`, {
          guid: sub ? `${guid}\\${sub}` : guid,
          name,
          dhcp: dhcp === void 0 ? "" : dhcp ? "Yes" : "No",
          ip,
          mask: str(iface, "DhcpSubnetMask") || str(iface, "SubnetMask"),
          gateway: str(iface, "DhcpDefaultGateway") || str(iface, "DefaultGateway"),
          dhcpServer: str(iface, "DhcpServer"),
          dns: str(iface, "NameServer") || str(iface, "DhcpNameServer"),
          domain: str(iface, "Domain") || str(iface, "DhcpDomain"),
          leaseObtained: lease ? unixToString(lease) : "",
          leaseEnds: leaseEnd ? unixToString(leaseEnd) : "",
          lastWrite: lastWrite(iface)
        })
      );
    };
    for (const iface of k.subkeys()) {
      add(iface, iface.name, "");
      for (const sub of iface.subkeys()) add(sub, iface.name, sub.name);
    }
    return table(
      "Network interfaces",
      [
        { key: "guid", label: "Interface", mono: true },
        { key: "name", label: "Connection name" },
        { key: "dhcp", label: "DHCP" },
        { key: "ip", label: "IP address", mono: true },
        { key: "mask", label: "Subnet mask", mono: true },
        { key: "gateway", label: "Gateway", mono: true },
        { key: "dhcpServer", label: "DHCP server", mono: true },
        { key: "dns", label: "DNS servers", mono: true },
        { key: "domain", label: "Domain" },
        { key: "leaseObtained", label: "Lease obtained (UTC)", mono: true },
        { key: "leaseEnds", label: "Lease ends (UTC)", mono: true },
        { key: "lastWrite", label: "Key last write (UTC)", mono: true }
      ],
      rows,
      [`Control set: ${ccs}. Sub-rows (GUID\\name) are per-network history kept by newer Windows versions.`],
      path
    );
  }
};
var SYSTEM_BOOKMARKS = [usbstor, usb, mountedDevices, computerName, timeZone, network];

// src/plugins/registry/bookmarks/shimcache.ts
function str16(d, o, len) {
  if (o < 0 || o + len > d.length) return "";
  return utf16(d.subarray(o, o + len)).replace(/\u0000+$/, "").replace(/^\\\?\?\\/, "");
}
function ft(d, o) {
  return filetimeToString(filetimeFromBytes(d, o));
}
function parseTs(d, start, win8) {
  const entries = [];
  const warnings = [];
  let o = start;
  let format = "";
  while (o + 12 <= d.length) {
    const sig = String.fromCharCode(d[o], d[o + 1], d[o + 2], d[o + 3]);
    if (sig !== "10ts" && sig !== "00ts") {
      warnings.push(`Stopped at offset ${o}: no entry signature.`);
      break;
    }
    const entrySize = u32(d, o + 8);
    const end = o + 12 + entrySize;
    if (end > d.length) {
      warnings.push(`Entry at offset ${o} runs past the end of the data.`);
      break;
    }
    let p = o + 12;
    const pathLen = u16(d, p);
    p += 2;
    const path = str16(d, p, pathLen);
    p += pathLen;
    let executed = "";
    if (win8) {
      format = sig === "00ts" ? "Windows 8.0" : "Windows 8.1";
      const pkgLen = u16(d, p);
      p += 2 + pkgLen;
      const insertFlags = u32(d, p);
      p += 8;
      executed = insertFlags & 2 ? "Yes" : "No";
    } else {
      format = "Windows 10/11";
    }
    const lastModified = ft(d, p);
    p += 8;
    const dataSize = u32(d, p);
    entries.push({ position: entries.length, path, lastModified, executed, dataSize });
    o = end;
  }
  return { format, entries, warnings };
}
function parseOld(d, vista) {
  const count = u32(d, 4);
  const header = vista ? 8 : 128;
  const warnings = [];
  const size64 = vista ? 32 : 48;
  const size32 = vista ? 24 : 32;
  const firstOff64 = Number(filetimeFromBytes(d, header + 8));
  const is64 = count > 0 && firstOff64 > 0 && firstOff64 < d.length && firstOff64 >= header + count * size64;
  const size = is64 ? size64 : size32;
  const entries = [];
  for (let i = 0; i < count; i++) {
    const o = header + i * size;
    if (o + size > d.length) {
      warnings.push(`Entry ${i} is past the end of the data.`);
      break;
    }
    const len = u16(d, o);
    const pathOff = is64 ? Number(filetimeFromBytes(d, o + 8)) : u32(d, o + 4);
    const t = is64 ? o + 16 : o + 8;
    const insertFlags = u32(d, t + 8);
    const dataSize = vista ? 0 : is64 ? Number(filetimeFromBytes(d, t + 16)) : u32(d, t + 16);
    entries.push({
      position: i,
      path: str16(d, pathOff, len),
      lastModified: ft(d, t),
      executed: insertFlags & 2 ? "Yes" : "No",
      dataSize
    });
  }
  const name = vista ? "Windows Vista / Server 2008" : "Windows 7 / Server 2008 R2";
  return { format: `${name} (${is64 ? "64" : "32"}-bit)`, entries, warnings };
}
function parseShimCache(d) {
  if (d.length < 8) return { format: "unknown", entries: [], warnings: ["Data is too short."] };
  const sig = u32(d, 0);
  if (sig === 3134984174) return parseOld(d, false);
  if (sig === 3134984190) return parseOld(d, true);
  if (sig === 3735928559) return { format: "Windows XP", entries: [], warnings: ["Windows XP format is not decoded yet."] };
  if (sig === 128 && d.length > 132) {
    const s = String.fromCharCode(d[128], d[129], d[130], d[131]);
    if (s === "00ts" || s === "10ts") return parseTs(d, 128, true);
  }
  if ((sig === 48 || sig === 52) && d.length > sig + 4) return parseTs(d, sig, false);
  return { format: "unknown", entries: [], warnings: [`Unknown header 0x${sig.toString(16)}.`] };
}

// src/plugins/registry/bookmarks/system2.ts
var S = "SYSTEM";
function ccsKey(ctx, sub) {
  const ccs = currentControlSet(ctx.hive);
  const path = `${ccs}\\${sub}`;
  return { ccs, path, key: ctx.hive.get(path) };
}
var shimcache = {
  id: "system.shimcache",
  group: S,
  section: "Execution",
  label: "AppCompatCache (ShimCache)",
  description: "Programs Windows checked for compatibility shims, with file last-modified times, newest entry first.",
  run(ctx) {
    const rows = [];
    const notes = [];
    let found = false;
    for (const ccs of controlSets(ctx.hive)) {
      const k = ctx.hive.get(`${ccs}\\Control\\Session Manager\\AppCompatCache`);
      const v = k?.value("AppCompatCache");
      if (!k || !v) continue;
      found = true;
      const r = parseShimCache(v.data());
      notes.push(`${ccs}: ${r.format}, ${r.entries.length} entries, key last write ${lastWrite(k)}.`);
      for (const w of r.warnings) notes.push(`${ccs}: ${w}`);
      for (const e of r.entries) {
        rows.push({
          ...row(ctx, k, `${ccs}:${e.position}`, {
            controlSet: ccs,
            position: String(e.position),
            path: e.path,
            lastModified: e.lastModified,
            executed: e.executed
          }, "AppCompatCache"),
          bytes: void 0
        });
      }
    }
    if (!found) return notFound("AppCompatCache", `${currentControlSet(ctx.hive)}\\Control\\Session Manager\\AppCompatCache`);
    notes.push(
      "Position 0 is the most recent entry. The time is the file's last-modified time from the file system, not when it ran.",
      `"Executed" is the insert flag kept by Vista, 7 and 8.x caches (Eric's AppCompatCacheParser shows NA for Vista). Windows 10 and 11 do not record it, and there an entry does not prove the program ran.`,
      "The NT prefix \\??\\ is removed from paths, as in AppCompatCacheParser.",
      "The cache is written to the registry at shutdown, so entries from the last session may be missing."
    );
    return table(
      "AppCompatCache (ShimCache)",
      [col("controlSet", "Control set"), col("position", "Position"), col("path", "Path", true), col("lastModified", "File last modified (UTC)", true), col("executed", "Executed")],
      rows,
      notes
    );
  }
};
function bamRows(ctx, svc, rows) {
  const found = [];
  for (const ccs of controlSets(ctx.hive).slice(0, 1)) {
    for (const sub of [`Services\\${svc}\\State\\UserSettings`, `Services\\${svc}\\UserSettings`]) {
      const path = `${ccs}\\${sub}`;
      const k = ctx.hive.get(path);
      if (!k) continue;
      found.push(path);
      for (const sidKey of k.subkeys()) {
        for (const v of sidKey.values()) {
          if (v.type !== 3) continue;
          const d = v.data();
          if (d.length < 8) continue;
          rows.push(
            row(ctx, sidKey, `${svc}:${sidKey.offset}:${v.name}`, {
              source: svc.toUpperCase(),
              sid: sidKey.name,
              program: v.name,
              lastRun: filetimeToString(filetimeFromBytes(d, 0))
            }, v.name)
          );
        }
      }
    }
  }
  return found;
}
var bam = {
  id: "system.bam",
  group: S,
  section: "Execution",
  label: "BAM / DAM",
  description: "Background Activity Moderator: programs each user ran, with the last run time (Windows 10 1709 and later).",
  run(ctx) {
    const rows = [];
    const found = [...bamRows(ctx, "bam", rows), ...bamRows(ctx, "dam", rows)];
    if (!found.length) return notFound("BAM / DAM", `${currentControlSet(ctx.hive)}\\Services\\bam\\State\\UserSettings`);
    rows.sort((a, b) => b.cells.lastRun.localeCompare(a.cells.lastRun));
    return table(
      "BAM / DAM",
      [col("source", "Source"), col("sid", "User SID", true), col("program", "Program", true), col("lastRun", "Last run (UTC)", true)],
      rows,
      ["Entries older than about a week are removed by Windows at boot. Device paths (\\Device\\HarddiskVolumeN) are as stored.", `Keys: ${found.join(", ")}`]
    );
  }
};
var START = { 0: "Boot", 1: "System", 2: "Automatic", 3: "Manual", 4: "Disabled" };
function serviceType(t) {
  if (t === void 0) return "";
  const parts = [];
  if (t & 1) parts.push("Kernel driver");
  if (t & 2) parts.push("File system driver");
  if (t & 4) parts.push("Adapter");
  if (t & 8) parts.push("Recognizer driver");
  if (t & 16) parts.push("Own process");
  if (t & 32) parts.push("Shared process");
  if (t & 64) parts.push("User service");
  if (t & 128) parts.push("User service instance");
  if (t & 256) parts.push("Interactive");
  return parts.join(", ") || `0x${t.toString(16)}`;
}
var services = {
  id: "system.services",
  group: S,
  section: "Persistence",
  label: "Services and drivers",
  description: "Every service and driver with its image path, start type, account and service DLL.",
  run(ctx) {
    const { ccs, path, key } = ccsKey(ctx, "Services");
    if (!key) return notFound("Services", path);
    const rows = [];
    for (const s of key.subkeys()) {
      const start = num(s, "Start");
      const type = num(s, "Type");
      const image = str(s, "ImagePath");
      const dll = str(s.subkey("Parameters"), "ServiceDll") || str(s, "ServiceDll");
      if (start === void 0 && type === void 0 && !image) continue;
      const delayed = num(s, "DelayedAutostart");
      const r = row(ctx, s, `${s.offset}`, {
        name: s.name,
        displayName: str(s, "DisplayName"),
        image,
        serviceDll: dll,
        start: start === void 0 ? "" : (START[start] || String(start)) + (delayed ? " (delayed)" : ""),
        type: serviceType(type),
        account: str(s, "ObjectName"),
        lastWrite: lastWrite(s)
      });
      const desc = str(s, "Description");
      if (desc) r.details = [["Description", desc]];
      rows.push(r);
    }
    return table(
      "Services and drivers",
      [
        col("name", "Service"),
        col("displayName", "Display name"),
        col("image", "Image path", true),
        col("serviceDll", "Service DLL", true),
        col("start", "Start"),
        col("type", "Type"),
        col("account", "Account"),
        col("lastWrite", "Key last write (UTC)", true)
      ],
      rows,
      [`Control set: ${ccs}. Display names starting with "@" are resource strings stored in a DLL and are shown as stored.`],
      path
    );
  }
};
var shutdown = {
  id: "system.shutdown",
  group: S,
  section: "System information",
  label: "Last shutdown",
  description: "The time Windows last shut down cleanly, and the shutdown count.",
  run(ctx) {
    const { ccs, path, key } = ccsKey(ctx, "Control\\Windows");
    if (!key) return notFound("Last shutdown", path);
    const rows = [];
    const t = filetimeValue(key.value("ShutdownTime"));
    if (key.value("ShutdownTime")) rows.push(row(ctx, key, "ShutdownTime", { property: "Last shutdown (UTC)", value: t || "(not set)" }, "ShutdownTime"));
    const wd = ctx.hive.get(`${ccs}\\Control\\Watchdog\\Display`);
    const count = num(wd, "ShutdownCount");
    if (wd && count !== void 0) rows.push(row(ctx, wd, "ShutdownCount", { property: "Shutdown count", value: String(count) }, "ShutdownCount"));
    const crash = ctx.hive.get(`${ccs}\\Control\\CrashControl`);
    if (crash?.value("DumpFile")) rows.push(row(ctx, crash, "DumpFile", { property: "Crash dump file", value: str(crash, "DumpFile") }, "DumpFile"));
    return table("Last shutdown", [col("property", "Property"), col("value", "Value", true)], rows, [`Control set: ${ccs}.`], path);
  }
};
var controlSetsBm = {
  id: "system.select",
  group: S,
  section: "System information",
  label: "Control sets",
  description: "Which control set is current, default, failed and last known good.",
  run(ctx) {
    const k = ctx.hive.get("Select");
    if (!k) return notFound("Control sets", "Select");
    const t = propertyTable(ctx, "Control sets", k, [["Current", "Current"], ["Default", "Default"], ["Failed", "Failed"], ["LastKnownGood", "Last known good"]]);
    t.notes = [`Control sets in this hive: ${controlSets(ctx.hive).sort().join(", ") || "none"}. Bookmarks read the current one.`];
    return t;
  }
};
var sourceOs = {
  id: "system.sourceos",
  group: S,
  section: "System information",
  label: "Previous Windows installs",
  description: "Windows versions that were on this system before a feature upgrade (Setup\\Source OS).",
  run(ctx) {
    const setup = ctx.hive.get("Setup");
    if (!setup) return notFound("Previous Windows installs", "Setup");
    const rows = [];
    for (const k of setup.subkeys()) {
      if (!/^Source OS/i.test(k.name)) continue;
      const it = k.value("InstallTime");
      rows.push(
        row(ctx, k, `${k.offset}`, {
          key: k.name,
          product: str(k, "ProductName"),
          version: str(k, "DisplayVersion") || str(k, "ReleaseId"),
          build: [str(k, "CurrentBuild"), num(k, "UBR")].filter((x) => x !== "" && x !== void 0).join("."),
          installDate: unixToString(num(k, "InstallDate") || 0),
          installTime: it ? filetimeValue(it) : "",
          owner: str(k, "RegisteredOwner"),
          lastWrite: lastWrite(k)
        })
      );
    }
    return table(
      "Previous Windows installs",
      [
        col("key", "Key"),
        col("product", "Product"),
        col("version", "Version"),
        col("build", "Build", true),
        col("installDate", "Install date (UTC)", true),
        col("installTime", "Install time (UTC)", true),
        col("owner", "Registered owner"),
        col("lastWrite", "Key last write (UTC)", true)
      ],
      rows,
      rows.length ? ["The date in the key name is shown as Windows wrote it. Its time zone is not documented, so it carries no time label."] : ["No Source OS keys: no feature upgrade recorded in this hive."],
      "Setup"
    );
  }
};
var setupInfo = {
  id: "system.setup",
  group: S,
  section: "System information",
  label: "Boot volume and language",
  description: "System partition, boot device and the language Windows was installed with.",
  run(ctx) {
    const rows = [];
    const setup = ctx.hive.get("Setup");
    for (const [n, label] of [["SystemPartition", "System partition"], ["OsLoaderPath", "OS loader path"], ["SetupType", "Setup type"], ["SystemSetupInProgress", "Setup in progress"], ["CloneTag", "Clone tag"]]) {
      if (setup?.value(n)) rows.push(row(ctx, setup, n, { property: label, value: decodeValue(setup.value(n).type, setup.value(n).data()).display, source: "Setup" }, n));
    }
    const { ccs } = ccsKey(ctx, "");
    const lang = ctx.hive.get(`${ccs}\\Control\\Nls\\Language`);
    for (const [n, label] of [["InstallLanguage", "Install language"], ["Default", "Default language"]]) {
      const v = str(lang, n);
      if (lang && v) rows.push(row(ctx, lang, n, { property: label, value: `${v}${LANGS[v.toUpperCase()] ? ` (${LANGS[v.toUpperCase()]})` : ""}`, source: lang.path }, n));
    }
    const ctl = ctx.hive.get(`${ccs}\\Control`);
    for (const [n, label] of [["SystemBootDevice", "Boot device"], ["FirmwareBootDevice", "Firmware boot device"]]) {
      if (ctl?.value(n)) rows.push(row(ctx, ctl, n, { property: label, value: str(ctl, n), source: ctl.path }, n));
    }
    if (!rows.length) return notFound("Boot volume and language", "Setup");
    return table("Boot volume and language", [col("property", "Property"), col("value", "Value", true), col("source", "Key", true)], rows);
  }
};
var LANGS = {
  "0409": "English (United States)",
  "0809": "English (United Kingdom)",
  "0420": "Urdu (Pakistan)",
  "0401": "Arabic (Saudi Arabia)",
  "0407": "German (Germany)",
  "040C": "French (France)",
  "0C0A": "Spanish (Spain)",
  "0410": "Italian (Italy)",
  "0419": "Russian",
  "0804": "Chinese (Simplified)",
  "0411": "Japanese",
  "0412": "Korean",
  "0416": "Portuguese (Brazil)",
  "0413": "Dutch",
  "041F": "Turkish",
  "0429": "Persian",
  "0439": "Hindi"
};
var NET_CLASS = "{4d36e972-e325-11ce-bfc1-08002be10318}";
var adapters = {
  id: "system.adapters",
  group: S,
  section: "Network",
  label: "Network adapters",
  description: "Network adapter drivers, including any MAC address set by hand (NetworkAddress).",
  run(ctx) {
    const { ccs, path, key } = ccsKey(ctx, `Control\\Class\\${NET_CLASS}`);
    if (!key) return notFound("Network adapters", path);
    const rows = [];
    for (const a of key.subkeys()) {
      if (!/^\d{4}$/.test(a.name)) continue;
      const mac2 = str(a, "NetworkAddress");
      const r = row(ctx, a, `${a.offset}`, {
        index: a.name,
        description: str(a, "DriverDesc"),
        provider: str(a, "ProviderName"),
        version: str(a, "DriverVersion"),
        date: str(a, "DriverDate"),
        guid: str(a, "NetCfgInstanceId"),
        component: str(a, "ComponentId"),
        mac: mac2,
        lastWrite: lastWrite(a)
      });
      if (mac2) r.tone = "warn";
      rows.push(r);
    }
    return table(
      "Network adapters",
      [
        col("index", "Index"),
        col("description", "Description"),
        col("provider", "Provider"),
        col("version", "Driver version"),
        col("date", "Driver date (no time zone)"),
        col("guid", "NetCfgInstanceId", true),
        col("component", "Component ID", true),
        col("mac", "MAC set by hand", true),
        col("lastWrite", "Key last write (UTC)", true)
      ],
      rows,
      [`Control set: ${ccs}. The NetCfgInstanceId matches the interface GUID in the Network interfaces bookmark. Rows with a hand-set MAC are highlighted.`],
      path
    );
  }
};
var ipv6 = {
  id: "system.ipv6",
  group: S,
  section: "Network",
  label: "Network interfaces (IPv6)",
  description: "Per-interface IPv6 (Tcpip6) settings as stored.",
  run(ctx) {
    const { ccs, path, key } = ccsKey(ctx, "Services\\Tcpip6\\Parameters\\Interfaces");
    if (!key) return notFound("Network interfaces (IPv6)", path);
    const rows = [];
    for (const i of key.subkeys()) {
      for (const v of i.values()) {
        rows.push(row(ctx, i, `${i.offset}:${v.name}`, { iface: i.name, name: v.name || "(default)", value: decodeValue(v.type, v.data()).display, lastWrite: lastWrite(i) }, v.name));
      }
      if (!i.values().length) rows.push(row(ctx, i, `${i.offset}`, { iface: i.name, name: "", value: "(no values)", lastWrite: lastWrite(i) }));
    }
    const params = ctx.hive.get(`${ccs}\\Services\\Tcpip6\\Parameters`);
    const duid = params?.value("Dhcpv6DUID");
    const notes = [`Control set: ${ccs}.`];
    if (duid) notes.push(`DHCPv6 DUID: ${hex(duid.data())}`);
    return table("Network interfaces (IPv6)", [col("iface", "Interface", true), col("name", "Value"), col("value", "Data", true), col("lastWrite", "Key last write (UTC)", true)], rows, notes, path);
  }
};
var SHARE_TYPES = { "0": "Disk", "1": "Printer", "2": "Device", "3": "IPC", "2147483648": "Disk (admin)", "2147483651": "IPC (admin)" };
var shares = {
  id: "system.shares",
  group: S,
  section: "Network",
  label: "Network shares",
  description: "Folders this computer shares on the network (LanmanServer\\Shares).",
  run(ctx) {
    const { ccs, path, key } = ccsKey(ctx, "Services\\LanmanServer\\Shares");
    if (!key) return notFound("Network shares", path);
    const rows = key.values().map((v) => {
      const kv = {};
      for (const line of v.type === 7 ? regMultiString(v.data()) : [str(key, v.name)]) {
        const i = line.indexOf("=");
        if (i > 0) kv[line.slice(0, i).toLowerCase()] = line.slice(i + 1);
      }
      return row(ctx, key, v.name, {
        name: v.name,
        path: kv.path || "",
        type: SHARE_TYPES[kv.type] || kv.type || "",
        remark: kv.remark || "",
        maxUses: kv.maxuses === "4294967295" ? "Unlimited" : kv.maxuses || "",
        permissions: kv.permissions || "",
        csc: kv.cscflags || ""
      }, v.name);
    });
    return table(
      "Network shares",
      [col("name", "Share"), col("path", "Path", true), col("type", "Type"), col("remark", "Remark"), col("maxUses", "Max users"), col("permissions", "Permissions"), col("csc", "Caching flags")],
      rows,
      [`Control set: ${ccs}. Default admin shares (C$, ADMIN$, IPC$) are not listed here unless they were created by hand. Key last write ${lastWrite(key)}.`],
      path
    );
  }
};
function mac(name) {
  return /^[0-9a-f]{12}$/i.test(name) ? name.match(/../g).join(":").toUpperCase() : name;
}
var bluetooth = {
  id: "system.bluetooth",
  group: S,
  section: "Devices",
  label: "Bluetooth devices",
  description: "Paired Bluetooth devices with name, address and last seen / connected times.",
  run(ctx) {
    const { ccs, path, key } = ccsKey(ctx, "Services\\BTHPORT\\Parameters\\Devices");
    if (!key) return notFound("Bluetooth devices", path);
    const rows = key.subkeys().map((d) => {
      const nameV = d.value("Name");
      let name = "";
      if (nameV) {
        const b = nameV.data();
        const z = b.indexOf(0);
        name = nameV.type === 1 ? str(d, "Name") : new TextDecoder("utf-8").decode(z >= 0 ? b.subarray(0, z) : b);
      }
      return row(ctx, d, `${d.offset}`, {
        address: mac(d.name),
        name,
        cod: d.value("COD") ? `0x${(num(d, "COD") || 0).toString(16).padStart(6, "0")}` : "",
        lastSeen: qwordTime(d, "LastSeen"),
        lastConnected: qwordTime(d, "LastConnected"),
        lastWrite: lastWrite(d)
      }, "Name");
    });
    return table(
      "Bluetooth devices",
      [col("address", "Address", true), col("name", "Name"), col("cod", "Class of device", true), col("lastSeen", "Last seen (UTC)", true), col("lastConnected", "Last connected (UTC)", true), col("lastWrite", "Key last write (UTC)", true)],
      rows,
      [`Control set: ${ccs}.`],
      path
    );
  }
};
var DEVICE_CLASSES = {
  "{53f56307-b6bf-11d0-94f2-00a0c91efb8b}": "Disk",
  "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}": "Volume",
  "{53f5630a-b6bf-11d0-94f2-00a0c91efb8b}": "Partition",
  "{53f56308-b6bf-11d0-94f2-00a0c91efb8b}": "CD-ROM",
  "{6ac27878-a6fa-4155-ba85-f98f491d4f33}": "Portable device (WPD)",
  "{f33fdc04-d1ac-4e8e-9a30-19bbd4b108ae}": "Portable device (WPD)",
  "{a5dcbf10-6530-11d2-901f-00c04fb951ed}": "USB device",
  "{10497b1b-ba51-44e5-8318-a65c837b6661}": "Volume snapshot / ReadyBoost",
  "{7fccc86c-228a-40ad-8a58-f590af7bfdce}": "Volume (VolMgr)",
  "{4d36e967-e325-11ce-bfc1-08002be10318}": "Disk drive",
  "{0850302a-b344-4fda-9be9-90576b8d46f0}": "Bluetooth radio",
  "{e6f07b5f-ee97-4a90-b076-33f57bf4eaa7}": "Bluetooth device"
};
var deviceClasses = {
  id: "system.deviceclasses",
  group: S,
  section: "Devices",
  label: "Device classes",
  description: "Device interfaces for disks, volumes, portable devices and USB devices (Control\\DeviceClasses).",
  run(ctx) {
    const { ccs, path, key } = ccsKey(ctx, "Control\\DeviceClasses");
    if (!key) return notFound("Device classes", path);
    const rows = [];
    for (const cls of key.subkeys()) {
      const label = DEVICE_CLASSES[cls.name.toLowerCase()];
      if (!label) continue;
      for (const dev of cls.subkeys()) {
        const decoded = dev.name.replace(/^##\?#/, "").replace(/#\{[0-9a-f-]+\}$/i, "").replace(/#/g, "\\");
        rows.push(row(ctx, dev, `${dev.offset}`, { kind: label, device: decoded, instance: str(dev, "DeviceInstance"), lastWrite: lastWrite(dev) }));
      }
    }
    rows.sort((a, b) => b.cells.lastWrite.localeCompare(a.cells.lastWrite));
    return table(
      "Device classes",
      [col("kind", "Interface class"), col("device", "Device", true), col("instance", "Device instance", true), col("lastWrite", "Key last write (UTC)", true)],
      rows,
      [`Control set: ${ccs}. Only storage, portable, USB and Bluetooth interface classes are listed; every class is in the tree. For disk and volume interfaces, the key last write is the first time the device was connected during the most recent boot session, not the first time ever (Windows Registry Forensics, ch. 3, citing Rob Lee's tests).`],
      path
    );
  }
};
function settingsTable(ctx, title, settings, notes) {
  const rows = [];
  for (const s of settings) {
    const k = ctx.hive.get(s.key);
    if (!k?.value(s.value)) continue;
    const v = k.value(s.value);
    const n = num(k, s.value);
    const sv = v.type === 7 ? regMultiString(v.data()).join(", ") : decodeValue(v.type, v.data()).display;
    const r = row(ctx, k, `${k.offset}:${s.value}`, { setting: s.label, value: sv, meaning: s.meaning(n, sv), key: `${s.key}\\${s.value}` }, s.value);
    if (s.warn?.(n, sv)) r.tone = "warn";
    rows.push(r);
  }
  return table(title, [col("setting", "Setting"), col("value", "Value", true), col("meaning", "Meaning"), col("key", "Key", true)], rows, notes);
}
var remoteAccess = {
  id: "system.remoteaccess",
  group: S,
  section: "Security settings",
  label: "RDP and remote access",
  description: "Remote Desktop, NLA, Restricted Admin, WDigest, LSA protection and port forwarding settings.",
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const c = `${ccs}\\Control`;
    const t = settingsTable(ctx, "RDP and remote access", [
      { key: `${c}\\Terminal Server`, value: "fDenyTSConnections", label: "Remote Desktop", meaning: (n) => n === 0 ? "Allowed" : n === 1 ? "Not allowed" : "", warn: (n) => n === 0 },
      { key: `${c}\\Terminal Server`, value: "fSingleSessionPerUser", label: "One session per user", meaning: (n) => n === 0 ? "No (several sessions allowed)" : "Yes" },
      { key: `${c}\\Terminal Server\\WinStations\\RDP-Tcp`, value: "UserAuthentication", label: "Network Level Authentication", meaning: (n) => n === 0 ? "Not required" : "Required", warn: (n) => n === 0 },
      { key: `${c}\\Terminal Server\\WinStations\\RDP-Tcp`, value: "PortNumber", label: "RDP port", meaning: (n) => n === 3389 ? "Default" : "Changed from 3389", warn: (n) => n !== void 0 && n !== 3389 },
      { key: `${c}\\Terminal Server\\WinStations\\RDP-Tcp`, value: "SecurityLayer", label: "RDP security layer", meaning: (n) => ["RDP", "Negotiate", "TLS"][n ?? -1] || "" },
      { key: `${c}\\Lsa`, value: "DisableRestrictedAdmin", label: "Restricted Admin mode", meaning: (n) => n === 0 ? "Enabled (pass-the-hash over RDP possible)" : "Disabled", warn: (n) => n === 0 },
      { key: `${c}\\Lsa`, value: "RunAsPPL", label: "LSA protection (RunAsPPL)", meaning: (n) => n ? "On" : "Off" },
      { key: `${c}\\Lsa`, value: "LmCompatibilityLevel", label: "LAN Manager auth level", meaning: (n) => n === void 0 ? "" : n < 3 ? "Sends LM/NTLMv1" : "NTLMv2 only", warn: (n) => n !== void 0 && n < 3 },
      { key: `${c}\\Lsa`, value: "NoLMHash", label: "Store LM hashes", meaning: (n) => n ? "No" : "Yes", warn: (n) => n === 0 },
      { key: `${c}\\SecurityProviders\\WDigest`, value: "UseLogonCredential", label: "WDigest plain-text credentials", meaning: (n) => n ? "Kept in memory" : "Not kept", warn: (n) => !!n },
      { key: `${c}\\Remote Assistance`, value: "fAllowToGetHelp", label: "Remote Assistance", meaning: (n) => n ? "Allowed" : "Not allowed" }
    ], [`Control set: ${ccs}. Highlighted rows weaken security or are often changed by attackers.`]);
    for (const dir of ["v4tov4", "v4tov6", "v6tov4", "v6tov6"]) {
      const pk = ctx.hive.get(`${ccs}\\Services\\PortProxy\\${dir}\\tcp`);
      if (!pk) continue;
      for (const v of pk.values()) {
        const r = row(ctx, pk, `${pk.offset}:${v.name}`, { setting: `Port forwarding (${dir})`, value: `${v.name} \u2192 ${str(pk, v.name)}`, meaning: "Listen address/port forwarded to target", key: pk.path }, v.name);
        r.tone = "warn";
        t.rows.push(r);
      }
    }
    return t;
  }
};
function lastAccess(n) {
  if (n === void 0) return "";
  const disabled = n & 1 ? "Disabled" : "Enabled";
  if (n & 2147483648) return `${disabled} (${n & 2 ? "system managed" : "user managed"})`;
  return disabled;
}
var fileSystem = {
  id: "system.filesystem",
  group: S,
  section: "Security settings",
  label: "File system settings",
  description: "Last-access updates, 8.3 names, compression, encryption, TRIM, page file clearing and prefetch.",
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const fs = `${ccs}\\Control\\FileSystem`;
    const mm = `${ccs}\\Control\\Session Manager\\Memory Management`;
    const on = (n) => n ? "Yes" : "No";
    return settingsTable(ctx, "File system settings", [
      { key: fs, value: "NtfsDisableLastAccessUpdate", label: "NTFS last-access time updates", meaning: (n) => lastAccess(n) },
      { key: fs, value: "NtfsDisable8dot3NameCreation", label: "8.3 short names disabled", meaning: (n) => ["No", "Yes", "Per volume", "Yes except system volume"][n ?? -1] || "" },
      { key: fs, value: "NtfsDisableCompression", label: "NTFS compression disabled", meaning: on },
      { key: fs, value: "NtfsDisableEncryption", label: "EFS encryption disabled", meaning: on },
      { key: fs, value: "NtfsEncryptPagingFile", label: "Page file encrypted", meaning: on },
      { key: fs, value: "DisableDeleteNotification", label: "TRIM disabled", meaning: (n) => n ? "Yes (deleted data may stay on SSD)" : "No (TRIM on: deleted data on SSD is usually gone)" },
      { key: mm, value: "ClearPageFileAtShutdown", label: "Clear page file at shutdown", meaning: on },
      { key: mm, value: "PagingFiles", label: "Page files", meaning: () => "" },
      { key: mm, value: "ExistingPageFiles", label: "Existing page files", meaning: () => "" },
      { key: `${mm}\\PrefetchParameters`, value: "EnablePrefetcher", label: "Prefetch", meaning: (n) => ["Disabled", "Applications only", "Boot only", "Applications and boot"][n ?? -1] || "", warn: (n) => n === 0 },
      { key: `${mm}\\PrefetchParameters`, value: "EnableSuperfetch", label: "Superfetch", meaning: (n) => ["Disabled", "Applications only", "Boot only", "Applications and boot"][n ?? -1] || "" },
      { key: `${ccs}\\Control\\Session Manager\\Power`, value: "HiberbootEnabled", label: "Fast startup (hybrid shutdown)", meaning: on }
    ], [`Control set: ${ccs}. These settings change which artifacts exist (prefetch, last-access times, page file, deleted data on SSDs).`]);
  }
};
var vss = {
  id: "system.vss",
  group: S,
  section: "Security settings",
  label: "Volume Shadow Copy settings",
  description: "What VSS and backup are told to skip, and whether the VSS service is disabled.",
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const rows = [];
    for (const list of ["FilesNotToSnapshot", "FilesNotToBackup", "KeysNotToRestore"]) {
      const k = ctx.hive.get(`${ccs}\\Control\\BackupRestore\\${list}`);
      if (!k) continue;
      for (const v of k.values()) {
        const entries = v.type === 7 ? regMultiString(v.data()) : [decodeValue(v.type, v.data()).display];
        rows.push(row(ctx, k, `${k.offset}:${v.name}`, { list, name: v.name, entries: entries.join(" | "), lastWrite: lastWrite(k) }, v.name));
      }
    }
    const svc = ctx.hive.get(`${ccs}\\Services\\VSS`);
    const start = num(svc, "Start");
    if (svc && start !== void 0) {
      const r = row(ctx, svc, "vss-start", { list: "VSS service", name: "Start", entries: START[start] || String(start), lastWrite: lastWrite(svc) }, "Start");
      if (start === 4) r.tone = "warn";
      rows.push(r);
    }
    return table(
      "Volume Shadow Copy settings",
      [col("list", "List"), col("name", "Name"), col("entries", "Entries", true), col("lastWrite", "Key last write (UTC)", true)],
      rows,
      [`Control set: ${ccs}. A disabled VSS service or unusual FilesNotToSnapshot entries can hide data from shadow copies.`]
    );
  }
};
var SYSTEM_BOOKMARKS_2 = [
  shimcache,
  bam,
  services,
  shutdown,
  controlSetsBm,
  sourceOs,
  setupInfo,
  adapters,
  ipv6,
  shares,
  bluetooth,
  deviceClasses,
  remoteAccess,
  fileSystem,
  vss
];

// src/plugins/registry/bookmarks/software.ts
var installed = {
  id: "software.installed",
  section: "Installed software",
  group: "SOFTWARE",
  label: "Installed programs",
  description: "Programs listed under Uninstall, for 64-bit and 32-bit views.",
  run(ctx) {
    const rows = [];
    const sources = [
      ["Microsoft\\Windows\\CurrentVersion\\Uninstall", "64-bit / native"],
      ["WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall", "32-bit"]
    ];
    for (const [path, arch] of sources) {
      const k = ctx.hive.get(path);
      if (!k) continue;
      for (const app of k.subkeys()) {
        const d = str(app, "InstallDate");
        const date = /^\d{8}$/.test(d) ? `${d.slice(0, 4)}-${d.slice(4, 6)}-${d.slice(6, 8)}` : d;
        rows.push(
          row(ctx, app, `${app.offset}`, {
            name: str(app, "DisplayName") || app.name,
            version: str(app, "DisplayVersion"),
            publisher: str(app, "Publisher"),
            installDate: date,
            location: str(app, "InstallLocation"),
            arch,
            keyName: app.name,
            lastWrite: lastWrite(app)
          })
        );
      }
    }
    rows.sort((a, b) => a.cells.name.localeCompare(b.cells.name));
    return table(
      "Installed programs",
      [
        { key: "name", label: "Name" },
        { key: "version", label: "Version" },
        { key: "publisher", label: "Publisher" },
        { key: "installDate", label: "Install date (no time zone)" },
        { key: "location", label: "Install location", mono: true },
        { key: "arch", label: "View" },
        { key: "keyName", label: "Key", mono: true },
        { key: "lastWrite", label: "Key last write (UTC)", mono: true }
      ],
      rows,
      ["Install date is the date text the installer recorded (YYYYMMDD). It has no time and no time zone, and is often missing."]
    );
  }
};
var runKeys2 = {
  id: "software.run",
  section: "Persistence",
  group: "SOFTWARE",
  label: "Run keys",
  description: "Programs set to start for every user.",
  run(ctx) {
    const base = "Microsoft\\Windows\\CurrentVersion";
    const { rows, found } = runKeyRows(ctx, [
      `${base}\\Run`,
      `${base}\\RunOnce`,
      `${base}\\Policies\\Explorer\\Run`,
      `WOW6432Node\\${base}\\Run`,
      `WOW6432Node\\${base}\\RunOnce`
    ]);
    return table("Run keys (machine)", RUN_COLUMNS, rows, runNotes(rows, found));
  }
};
var osVersion = {
  id: "software.osversion",
  section: "System information",
  group: "SOFTWARE",
  label: "Windows version",
  description: "Product name, build, install date and registered owner.",
  run(ctx) {
    const path = "Microsoft\\Windows NT\\CurrentVersion";
    const k = ctx.hive.get(path);
    if (!k) return notFound("Windows version", path);
    const rows = [];
    const add = (property, value, valueName) => {
      if (value) rows.push(row(ctx, k, valueName, { property, value }, valueName));
    };
    add("Product name", str(k, "ProductName"), "ProductName");
    add("Edition", str(k, "EditionID"), "EditionID");
    add("Display version", str(k, "DisplayVersion"), "DisplayVersion");
    add("Release ID", str(k, "ReleaseId"), "ReleaseId");
    add("Current version", str(k, "CurrentVersion"), "CurrentVersion");
    add("Build", str(k, "CurrentBuild") || str(k, "CurrentBuildNumber"), "CurrentBuild");
    const ubr = num(k, "UBR");
    if (ubr !== void 0) add("Update build revision (UBR)", String(ubr), "UBR");
    add("Build lab", str(k, "BuildLabEx") || str(k, "BuildLab"), "BuildLabEx");
    add("Service pack (CSDVersion)", str(k, "CSDVersion"), "CSDVersion");
    const installDate = num(k, "InstallDate");
    if (installDate) add("Install date (UTC)", unixToString(installDate), "InstallDate");
    const it = k.value("InstallTime");
    if (it && it.data().length >= 8) {
      const d = it.data();
      add("Install time (UTC)", filetimeToString(new DataView(d.buffer, d.byteOffset, 8).getBigUint64(0, true)), "InstallTime");
    }
    add("Registered owner", str(k, "RegisteredOwner"), "RegisteredOwner");
    add("Registered organization", str(k, "RegisteredOrganization"), "RegisteredOrganization");
    add("Product ID", str(k, "ProductId"), "ProductId");
    add("System root", str(k, "SystemRoot"), "SystemRoot");
    const build = parseInt(str(k, "CurrentBuild") || str(k, "CurrentBuildNumber"), 10);
    const notes = [`Key last write (UTC) ${lastWrite(k)}.`];
    if (build >= 22e3 && /Windows 10/.test(str(k, "ProductName"))) {
      notes.push('Build 22000 or later is Windows 11, even though ProductName still says "Windows 10".');
    }
    return table(
      "Windows version",
      [
        { key: "property", label: "Property" },
        { key: "value", label: "Value" }
      ],
      rows,
      notes,
      path
    );
  }
};
var SOFTWARE_BOOKMARKS = [installed, runKeys2, osVersion];

// src/plugins/registry/bookmarks/software2.ts
var SW = "SOFTWARE";
var CV = "Microsoft\\Windows\\CurrentVersion";
var NT = "Microsoft\\Windows NT\\CurrentVersion";
var TASK_STATE = { 0: "Unknown", 1: "Disabled", 2: "Queued", 3: "Ready", 4: "Running" };
function parseDynamicInfo(d) {
  const t = (o) => d.length >= o + 8 ? filetimeToString(filetimeFromBytes(d, o)) : "";
  return {
    created: t(4),
    lastRun: t(12),
    lastSuccess: d.length >= 36 ? t(28) : "",
    result: d.length >= 28 ? `0x${u32(d, 24).toString(16).toUpperCase().padStart(8, "0")}` : "",
    state: d.length >= 24 ? TASK_STATE[u32(d, 20)] || String(u32(d, 20)) : ""
  };
}
function parseTaskActions(d) {
  const out2 = [];
  const s = (o) => {
    const len = u32(d, o);
    if (o + 4 + len > d.length || len % 2) return void 0;
    return [utf16(d.subarray(o + 4, o + 4 + len)), o + 4 + len];
  };
  try {
    const version = u16(d, 0);
    let o = 2;
    if (version >= 2) {
      const ctxStr = s(o);
      if (!ctxStr) throw new Error("context");
      o = ctxStr[1];
    }
    while (o + 2 <= d.length) {
      const magic = u16(d, o);
      o += 2;
      const id = s(o);
      if (!id) break;
      o = id[1];
      if (magic === 26214) {
        const cmd = s(o);
        if (!cmd) break;
        o = cmd[1];
        const args = s(o);
        if (!args) break;
        o = args[1];
        const wd = s(o);
        if (!wd) break;
        o = wd[1];
        if (version >= 3) o += 2;
        out2.push([cmd[0], args[0]].filter(Boolean).join(" ") + (wd[0] ? `  (in ${wd[0]})` : ""));
      } else if (magic === 30583) {
        const clsid = d.subarray(o, o + 16);
        o += 16;
        const data = s(o);
        if (!data) break;
        o = data[1];
        out2.push(`COM handler ${hex(clsid)}${data[0] ? " " + data[0] : ""}`);
      } else {
        out2.push(`Action type 0x${magic.toString(16)}`);
        break;
      }
    }
  } catch {
  }
  if (!out2.length) return utf16Strings(d, 4).filter((x) => x !== "Author" && x !== "LocalSystem").slice(0, 4);
  return out2;
}
var tasks = {
  id: "software.tasks",
  group: SW,
  section: "Persistence",
  label: "Scheduled tasks",
  description: "Tasks from the TaskCache with their actions, created and last run times, and whether they are hidden.",
  run(ctx) {
    const base = `${NT}\\Schedule\\TaskCache`;
    const tk = ctx.hive.get(`${base}\\Tasks`);
    if (!tk) return notFound("Scheduled tasks", `${base}\\Tasks`);
    const treeById = /* @__PURE__ */ new Map();
    const walk3 = (k) => {
      const id = str(k, "Id");
      if (id) treeById.set(id.toUpperCase(), k);
      for (const s of k.subkeys()) walk3(s);
    };
    const tree = ctx.hive.get(`${base}\\Tree`);
    if (tree) walk3(tree);
    const writesSd = [...treeById.values()].some((k) => !!k.value("SD"));
    const rows = [];
    for (const t of tk.subkeys()) {
      const dyn = t.value("DynamicInfo");
      const di = dyn ? parseDynamicInfo(dyn.data()) : { created: "", lastRun: "", lastSuccess: "", result: "", state: "" };
      const actions = t.value("Actions");
      const tr = treeById.get(t.name.toUpperCase());
      const hasSd = !!tr?.value("SD");
      const hidden = tr ? num(tr, "Index") === 0 || writesSd && !hasSd : false;
      const r = row(ctx, t, `${t.offset}`, {
        path: str(t, "Path") || (tr ? tr.path.slice(tr.path.toLowerCase().indexOf("\\tree") + 5) : ""),
        actions: actions ? parseTaskActions(actions.data()).join(" | ") : "",
        author: str(t, "Author"),
        created: di.created,
        lastRun: di.lastRun,
        lastSuccess: di.lastSuccess,
        result: di.result,
        state: di.state,
        registered: str(t, "Date"),
        inTree: tr ? hidden ? "Hidden" : "Yes" : "No",
        lastWrite: lastWrite(t),
        id: t.name
      }, "DynamicInfo");
      const regTz = textDateTz(r.cells.registered);
      if (regTz) r.cellTz = { registered: regTz };
      if (hidden || !tr) r.tone = "warn";
      const desc = str(t, "Description");
      if (desc) r.details = [["Description", desc]];
      rows.push(r);
    }
    rows.sort((a, b) => (b.cells.lastRun || b.cells.created).localeCompare(a.cells.lastRun || a.cells.created));
    return table(
      "Scheduled tasks",
      [
        col("path", "Task"),
        col("actions", "Action", true),
        col("author", "Author"),
        col("created", "Created (UTC)", true),
        col("lastRun", "Last run (UTC)", true),
        col("lastSuccess", "Last success (UTC)", true),
        col("result", "Last result", true),
        col("state", "State"),
        col("registered", "Registration date"),
        col("inTree", "In Tree"),
        col("id", "Task ID", true)
      ],
      rows,
      [
        'Times come from DynamicInfo. "Hidden" means the Tree entry has Index 0, or has no security descriptor while other tasks in this hive do; either hides the task from Task Scheduler (a known attacker trick). Vista/2008 never stores a security descriptor, so only Index 0 counts there. "No" means the task has no Tree entry.',
        "The task XML files in C:\\Windows\\System32\\Tasks hold the full definition."
      ],
      `${base}\\Tasks`
    );
  }
};
function startupApprovedRows(ctx, base, rows) {
  let found = false;
  for (const sub of ["Run", "Run32", "StartupFolder"]) {
    const k = ctx.hive.get(`${base}\\Explorer\\StartupApproved\\${sub}`);
    if (!k) continue;
    found = true;
    for (const v of k.values()) {
      const d = v.data();
      const flag = d.length >= 4 ? u32(d, 0) : 0;
      const disabled = (flag & 1) === 1;
      const when = d.length >= 12 ? filetimeToString(filetimeFromBytes(d, 4)) : "";
      const r = row(ctx, k, `${k.offset}:${v.name}`, { list: sub, name: v.name, state: disabled ? "Disabled" : "Enabled", disabledAt: disabled ? when : "", flag: `0x${flag.toString(16).padStart(2, "0")}` }, v.name);
      if (disabled) r.tone = "warn";
      rows.push(r);
    }
  }
  return found;
}
var STARTUP_COLUMNS = [col("list", "List"), col("name", "Entry"), col("state", "State"), col("disabledAt", "Disabled at (UTC)", true), col("flag", "Flag", true)];
var STARTUP_NOTE = "Names match entries in the Run keys and Startup folder. An odd first byte means the user turned the entry off (e.g. in Task Manager); the time is when.";
var startupApproved = {
  id: "software.startupapproved",
  group: SW,
  section: "Persistence",
  label: "Startup programs (enabled/disabled)",
  description: "Whether each machine-wide startup entry is enabled, and when it was disabled.",
  run(ctx) {
    const rows = [];
    if (!startupApprovedRows(ctx, CV, rows)) return notFound("Startup programs", `${CV}\\Explorer\\StartupApproved`);
    return table("Startup programs (machine)", STARTUP_COLUMNS, rows, [STARTUP_NOTE]);
  }
};
var PROFILE_SIDS = { "S-1-5-18": "SYSTEM", "S-1-5-19": "LOCAL SERVICE", "S-1-5-20": "NETWORK SERVICE" };
var profiles = {
  id: "software.profiles",
  group: SW,
  section: "Accounts",
  label: "User profiles",
  description: "User profiles on this system (ProfileList): SID, profile folder and load / unload times.",
  run(ctx) {
    const path = `${NT}\\ProfileList`;
    const k = ctx.hive.get(path);
    if (!k) return notFound("User profiles", path);
    const rows = k.subkeys().map((p) => {
      const r = row(ctx, p, `${p.offset}`, {
        sid: p.name,
        account: PROFILE_SIDS[p.name] || (/-500$/.test(p.name) ? "Built-in Administrator" : ""),
        path: str(p, "ProfileImagePath"),
        loaded: splitTime(p, "LocalProfileLoadTimeLow", "LocalProfileLoadTimeHigh") || splitTime(p, "ProfileLoadTimeLow", "ProfileLoadTimeHigh"),
        unloaded: splitTime(p, "LocalProfileUnloadTimeLow", "LocalProfileUnloadTimeHigh"),
        state: p.value("State") ? `0x${(num(p, "State") || 0).toString(16)}` : "",
        lastWrite: lastWrite(p)
      }, "ProfileImagePath");
      if (/\.bak$/i.test(p.name)) r.tone = "warn";
      return r;
    });
    return table(
      "User profiles",
      [col("sid", "SID", true), col("account", "Well-known account"), col("path", "Profile path", true), col("loaded", "Last loaded (UTC)", true), col("unloaded", "Last unloaded (UTC)", true), col("state", "State", true), col("lastWrite", "Key last write (UTC)", true)],
      rows,
      ['A SID ending in ".bak" is a profile Windows could not load and recreated (highlighted). Domain SIDs are resolved in SAM or on the domain controller.'],
      path
    );
  }
};
var logon = {
  id: "software.logon",
  group: SW,
  section: "Accounts",
  label: "Last logged-on user",
  description: "The last user shown at the logon screen, auto-logon settings and the Winlogon shell.",
  run(ctx) {
    const rows = [];
    const ui = ctx.hive.get(`${CV}\\Authentication\\LogonUI`);
    for (const [n, label] of [["LastLoggedOnUser", "Last logged-on user"], ["LastLoggedOnSAMUser", "Last logged-on SAM user"], ["LastLoggedOnDisplayName", "Display name"], ["LastLoggedOnUserSID", "User SID"], ["SelectedUserSID", "Selected user SID"]]) {
      if (ui?.value(n)) rows.push(row(ctx, ui, n, { property: label, value: str(ui, n), key: ui.path }, n));
    }
    const wl = ctx.hive.get(`${NT}\\Winlogon`);
    if (wl) {
      for (const [n, label] of [["DefaultUserName", "Default user name"], ["DefaultDomainName", "Default domain"], ["AltDefaultUserName", "Alt. default user name"], ["AutoAdminLogon", "Auto logon"], ["Shell", "Shell"], ["Userinit", "Userinit"], ["LastUsedUsername", "Last used user name"]]) {
        if (!wl.value(n)) continue;
        const v = str(wl, n);
        const r = row(ctx, wl, n, { property: label, value: n === "AutoAdminLogon" ? `${v} (${v === "1" ? "on" : "off"})` : v, key: wl.path }, n);
        if (n === "Shell" && !/^explorer\.exe,?$/i.test(v.trim()) || n === "Userinit" && !/^C:\\Windows\\system32\\userinit\.exe,?$/i.test(v.trim()) || n === "AutoAdminLogon" && v === "1") r.tone = "warn";
        rows.push(r);
      }
      const pw = wl.value("DefaultPassword");
      if (pw) {
        const r = row(ctx, wl, "DefaultPassword", { property: "Stored auto-logon password", value: `Present (${str(wl, "DefaultPassword").length} characters, open the value to see it)`, key: wl.path }, "DefaultPassword");
        r.tone = "warn";
        rows.push(r);
      }
    }
    if (!rows.length) return notFound("Last logged-on user", `${CV}\\Authentication\\LogonUI`);
    return table("Last logged-on user", [col("property", "Property"), col("value", "Value", true), col("key", "Key", true)], rows, ["A Shell or Userinit other than the Windows default is highlighted, as is a stored auto-logon password."]);
  }
};
var NAME_TYPES = { 6: "Wired", 71: "Wireless", 23: "Mobile broadband", 243: "Mobile broadband", 83: "VPN", 26: "Wired (other)" };
var CATEGORY = { 0: "Public", 1: "Private", 2: "Domain" };
var networkList = {
  id: "software.networklist",
  group: SW,
  section: "Network",
  label: "Network history",
  description: "Networks this computer connected to, with first and last connected dates and the gateway MAC.",
  run(ctx) {
    const base = `${NT}\\NetworkList`;
    const prof = ctx.hive.get(`${base}\\Profiles`);
    if (!prof) return notFound("Network history", `${base}\\Profiles`);
    const sigs = /* @__PURE__ */ new Map();
    for (const kind of ["Managed", "Unmanaged"]) {
      for (const s of ctx.hive.get(`${base}\\Signatures\\${kind}`)?.subkeys() || []) {
        const g = str(s, "ProfileGuid").toUpperCase();
        if (g) sigs.set(g, s);
      }
    }
    const rows = prof.subkeys().map((p) => {
      const sig = sigs.get(p.name.toUpperCase());
      const gw = sig?.value("DefaultGatewayMac")?.data();
      const created = p.value("DateCreated")?.data();
      const last = p.value("DateLastConnected")?.data();
      const nt = num(p, "NameType");
      const cat = num(p, "Category");
      return row(ctx, p, `${p.offset}`, {
        name: str(p, "ProfileName"),
        description: str(p, "Description"),
        type: nt === void 0 ? "" : NAME_TYPES[nt] || `0x${nt.toString(16)}`,
        category: cat === void 0 ? "" : CATEGORY[cat] || String(cat),
        managed: yesNo(num(p, "Managed")),
        firstConnected: created ? systemTime(created) : "",
        lastConnected: last ? systemTime(last) : "",
        gateway: gw && gw.length ? Array.from(gw, (b) => b.toString(16).padStart(2, "0").toUpperCase()).join(":") : "",
        dns: str(sig, "DnsSuffix"),
        guid: p.name
      }, "DateLastConnected");
    });
    rows.sort((a, b) => b.cells.lastConnected.localeCompare(a.cells.lastConnected));
    return table(
      "Network history",
      [
        col("name", "Network"),
        col("description", "Description"),
        col("type", "Type"),
        col("category", "Category"),
        col("managed", "Managed"),
        col("firstConnected", "First connected (local)", true),
        col("lastConnected", "Last connected (local)", true),
        col("gateway", "Gateway MAC", true),
        col("dns", "DNS suffix"),
        col("guid", "Profile", true)
      ],
      rows,
      ["These dates are SYSTEMTIME values in the computer's local time, not UTC. Use the Time zone bookmark in SYSTEM to convert.", "The gateway MAC can be looked up to identify the router or Wi-Fi access point."],
      `${base}\\Profiles`
    );
  }
};
var appPaths = {
  id: "software.apppaths",
  group: SW,
  section: "Installed software",
  label: "App Paths",
  description: "Executable names Windows can start without a full path, and where they point.",
  run(ctx) {
    const rows = [];
    for (const [p, view] of [[`${CV}\\App Paths`, "Native"], [`WOW6432Node\\${CV}\\App Paths`, "32-bit"]]) {
      for (const a of ctx.hive.get(p)?.subkeys() || []) {
        rows.push(row(ctx, a, `${a.offset}`, { name: a.name, path: str(a, ""), extra: str(a, "Path"), view, lastWrite: lastWrite(a) }, ""));
      }
    }
    if (!rows.length) return notFound("App Paths", `${CV}\\App Paths`);
    return table("App Paths", [col("name", "Executable"), col("path", "Points to", true), col("extra", "Path value", true), col("view", "View"), col("lastWrite", "Key last write (UTC)", true)], rows, ["An entry pointing somewhere unexpected can hijack a program name typed in Run."]);
  }
};
var msi = {
  id: "software.msi",
  group: SW,
  section: "Installed software",
  label: "MSI products",
  description: "Products installed by Windows Installer, per user SID, with install source and cached package.",
  run(ctx) {
    const base = `${CV}\\Installer\\UserData`;
    const ud = ctx.hive.get(base);
    if (!ud) return notFound("MSI products", base);
    const rows = [];
    for (const sid of ud.subkeys()) {
      for (const p of sid.subkey("Products")?.subkeys() || []) {
        const ip = p.subkey("InstallProperties");
        if (!ip) continue;
        const d = str(ip, "InstallDate");
        rows.push(
          row(ctx, ip, `${ip.offset}`, {
            name: str(ip, "DisplayName"),
            version: str(ip, "DisplayVersion"),
            publisher: str(ip, "Publisher"),
            installDate: /^\d{8}$/.test(d) ? `${d.slice(0, 4)}-${d.slice(4, 6)}-${d.slice(6)}` : d,
            source: str(ip, "InstallSource"),
            pkg: str(ip, "LocalPackage"),
            sid: sid.name,
            lastWrite: lastWrite(ip)
          })
        );
      }
    }
    rows.sort((a, b) => a.cells.name.localeCompare(b.cells.name));
    return table(
      "MSI products",
      [col("name", "Product"), col("version", "Version"), col("publisher", "Publisher"), col("installDate", "Install date (no time zone)"), col("source", "Install source", true), col("pkg", "Cached package", true), col("sid", "Installed for", true), col("lastWrite", "Key last write (UTC)", true)],
      rows,
      ["Install source shows where the installer was run from (e.g. a Downloads folder or USB drive)."],
      base
    );
  }
};
var defender = {
  id: "software.defender",
  group: SW,
  section: "Security settings",
  label: "Windows Defender",
  description: "Defender on/off settings, exclusions and cloud reporting, from local settings and Group Policy.",
  run(ctx) {
    const rows = [];
    const sources = [["Microsoft\\Windows Defender", "Local"], ["Policies\\Microsoft\\Windows Defender", "Policy"]];
    const off = /* @__PURE__ */ new Set(["DisableAntiSpyware", "DisableAntiVirus", "DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableOnAccessProtection", "DisableScanOnRealtimeEnable", "DisableIOAVProtection"]);
    for (const [base, src] of sources) {
      const root = ctx.hive.get(base);
      if (!root) continue;
      const visit = (k, depth) => {
        const rel = k.path.slice(root.path.length).replace(/^\\/, "") || "(root)";
        const isExcl = /^Exclusions\\/i.test(rel);
        for (const v of k.values()) {
          const val = decodeValue(v.type, v.data()).display;
          let interesting = isExcl || off.has(v.name) || /^(Spynet|SubmitSamplesConsent|SpynetReporting|TamperProtection|PUAProtection|ServiceStartStates|ProductStatus|DisableLocalAdminMerge)$/i.test(v.name);
          if (!interesting && depth <= 1 && /^(Features|Real-Time Protection|Spynet|Exclusions)$/i.test(k.name)) interesting = true;
          if (!interesting) continue;
          const r = row(ctx, k, `${k.offset}:${v.name}`, { source: src, area: rel, setting: v.name, value: val, lastWrite: lastWrite(k) }, v.name);
          if (isExcl || off.has(v.name) && num(k, v.name) === 1 || v.name === "TamperProtection" && num(k, v.name) === 4) r.tone = "warn";
          rows.push(r);
        }
        if (depth < 3) for (const s of k.subkeys()) visit(s, depth + 1);
      };
      visit(root, 0);
    }
    if (!rows.length) return notFound("Windows Defender", "Microsoft\\Windows Defender");
    return table(
      "Windows Defender",
      [col("source", "Source"), col("area", "Area"), col("setting", "Setting"), col("value", "Value", true), col("lastWrite", "Key last write (UTC)", true)],
      rows,
      ["Exclusions (value names are the excluded paths, extensions or processes) and switched-off protections are highlighted. TamperProtection 5 = on, 4 = off."]
    );
  }
};
var ifeo = {
  id: "software.ifeo",
  group: SW,
  section: "Persistence",
  label: "IFEO and SilentProcessExit",
  description: "Image File Execution Options debuggers, global flags and SilentProcessExit monitors (hijack persistence).",
  run(ctx) {
    const rows = [];
    for (const base of [NT, `WOW6432Node\\${NT}`]) {
      for (const e of ctx.hive.get(`${base}\\Image File Execution Options`)?.subkeys() || []) {
        for (const n of ["Debugger", "GlobalFlag", "VerifierDlls"]) {
          const v = e.value(n);
          if (!v) continue;
          const val = n === "GlobalFlag" ? `0x${(num(e, n) || 0).toString(16)}${(num(e, n) || 0) & 512 ? " (monitor silent exit)" : ""}` : str(e, n);
          const r = row(ctx, e, `${e.offset}:${n}`, { program: e.name, kind: "IFEO", setting: n, value: val, lastWrite: lastWrite(e) }, n);
          if (n === "Debugger" || n === "VerifierDlls" || (num(e, n) || 0) & 512) r.tone = "warn";
          rows.push(r);
        }
      }
      for (const e of ctx.hive.get(`${base}\\SilentProcessExit`)?.subkeys() || []) {
        for (const v of e.values()) {
          const r = row(ctx, e, `${e.offset}:${v.name}`, { program: e.name, kind: "SilentProcessExit", setting: v.name, value: decodeValue(v.type, v.data()).display, lastWrite: lastWrite(e) }, v.name);
          if (v.name === "MonitorProcess") r.tone = "warn";
          rows.push(r);
        }
      }
    }
    return table(
      "IFEO and SilentProcessExit",
      [col("program", "Program"), col("kind", "Key"), col("setting", "Setting"), col("value", "Value", true), col("lastWrite", "Key last write (UTC)", true)],
      rows,
      [rows.length ? "Only entries with a Debugger, GlobalFlag or VerifierDlls are listed. A Debugger runs instead of the program; MonitorProcess runs when it exits." : "No IFEO debuggers, global flags or SilentProcessExit monitors found."]
    );
  }
};
function consentRows(ctx, base, rows) {
  const cs = ctx.hive.get(`${base}\\CapabilityAccessManager\\ConsentStore`);
  if (!cs) return false;
  const add = (cap, app, packaged) => {
    const start = qwordTime(app, "LastUsedTimeStart");
    const stop = qwordTime(app, "LastUsedTimeStop");
    rows.push(row(ctx, app, `${app.offset}`, {
      capability: cap,
      app: packaged ? app.name : app.name.replace(/#/g, "\\"),
      access: str(app, "Value"),
      start,
      stop,
      lastWrite: lastWrite(app)
    }, "LastUsedTimeStart"));
  };
  for (const cap of cs.subkeys()) {
    for (const app of cap.subkeys()) {
      if (app.name === "NonPackaged") for (const np of app.subkeys()) add(cap.name, np, false);
      else add(cap.name, app, true);
    }
  }
  return true;
}
var CONSENT_COLUMNS = [col("capability", "Capability"), col("app", "App", true), col("access", "Access"), col("start", "Last used start (UTC)", true), col("stop", "Last used stop (UTC)", true), col("lastWrite", "Key last write (UTC)", true)];
var CONSENT_NOTE = "Capabilities include webcam, microphone, location and more. Non-packaged apps are shown with their full path; a stop time of empty with a start time can mean the app was still using the device.";
var consent = {
  id: "software.consent",
  group: SW,
  section: "Execution",
  label: "Microphone, webcam and location use",
  description: "Apps that used the microphone, webcam, location and other capabilities, with last used times.",
  run(ctx) {
    const rows = [];
    if (!consentRows(ctx, CV, rows)) return notFound("Capability use", `${CV}\\CapabilityAccessManager\\ConsentStore`);
    rows.sort((a, b) => b.cells.start.localeCompare(a.cells.start));
    return table("Microphone, webcam and location use (machine)", CONSENT_COLUMNS, rows, [CONSENT_NOTE, "Per-user use is in each NTUSER.DAT."]);
  }
};
var volumes = {
  id: "software.volumes",
  group: SW,
  section: "Devices",
  label: "Volume labels and portable devices",
  description: "Volume labels seen per drive letter (VolumeInfoCache) and portable device names (WPD).",
  run(ctx) {
    const rows = [];
    for (const v of ctx.hive.get("Microsoft\\Windows Search\\VolumeInfoCache")?.subkeys() || []) {
      rows.push(row(ctx, v, `${v.offset}`, { source: "VolumeInfoCache", name: v.name, label: str(v, "VolumeLabel"), detail: v.value("DriveType") ? `Drive type ${num(v, "DriveType")}` : "", lastWrite: lastWrite(v) }, "VolumeLabel"));
    }
    for (const d of ctx.hive.get("Microsoft\\Windows Portable Devices\\Devices")?.subkeys() || []) {
      const serial = /#([^#]+)#\{/.exec(d.name)?.[1] || "";
      rows.push(row(ctx, d, `${d.offset}`, { source: "Portable Devices", name: d.name, label: str(d, "FriendlyName"), detail: serial ? `Serial / id ${serial}` : "", lastWrite: lastWrite(d) }, "FriendlyName"));
    }
    if (!rows.length) return notFound("Volume labels and portable devices", "Microsoft\\Windows Search\\VolumeInfoCache");
    return table(
      "Volume labels and portable devices",
      [col("source", "Source"), col("name", "Drive / device", true), col("label", "Label / name"), col("detail", "Detail", true), col("lastWrite", "Key last write (UTC)", true)],
      rows,
      [`Portable device names (e.g. a USB stick's label "E:\\ KINGSTON") link a serial to a drive letter. Match serials with the USBSTOR bookmark in SYSTEM.`]
    );
  }
};
var syncRoots = {
  id: "software.syncroots",
  group: SW,
  section: "Files and folders",
  label: "Cloud sync folders",
  description: "OneDrive, Dropbox, Google Drive and other cloud sync roots, by account and local folder.",
  run(ctx) {
    const base = `${CV}\\Explorer\\SyncRootManager`;
    const k = ctx.hive.get(base);
    if (!k) return notFound("Cloud sync folders", base);
    const rows = [];
    for (const r of k.subkeys()) {
      const parts = r.name.split("!");
      const usr = r.subkey("UserSyncRoots");
      const folders = usr ? usr.values().map((v) => ({ sid: v.name, path: str(usr, v.name) })) : [{ sid: parts[1] || "", path: "" }];
      for (const f of folders) {
        rows.push(row(ctx, usr || r, `${r.offset}:${f.sid}`, { provider: parts[0] || r.name, sid: f.sid, account: parts.slice(2).join("!"), folder: f.path, name: str(r, "DisplayNameResource"), lastWrite: lastWrite(r) }, usr ? f.sid : void 0));
      }
    }
    return table(
      "Cloud sync folders",
      [col("provider", "Provider"), col("account", "Account"), col("folder", "Local folder", true), col("sid", "User SID", true), col("name", "Display name"), col("lastWrite", "Key last write (UTC)", true)],
      rows,
      ['The key name holds provider!SID!account. Personal OneDrive accounts show as "Personal", business ones as "Business1" with a tenant id.'],
      base
    );
  }
};
var IMPORTANT_LOGS = /^(Security|System|Application|Windows PowerShell|Microsoft-Windows-PowerShell\/Operational|Microsoft-Windows-Sysmon\/Operational|Microsoft-Windows-TaskScheduler\/Operational|Microsoft-Windows-TerminalServices-.*|Microsoft-Windows-Windows Defender\/Operational|Microsoft-Windows-WMI-Activity\/Operational|Microsoft-Windows-Bits-Client\/Operational)$/i;
var evtChannels = {
  id: "software.evtchannels",
  group: SW,
  section: "Security settings",
  label: "Event log channels",
  description: "Which event logs are enabled or disabled; key logs that are disabled are highlighted.",
  run(ctx) {
    const base = `${CV}\\WINEVT\\Channels`;
    const k = ctx.hive.get(base);
    if (!k) return notFound("Event log channels", base);
    const rows = k.subkeys().map((c) => {
      const en = num(c, "Enabled");
      const important = IMPORTANT_LOGS.test(c.name);
      const r = row(ctx, c, `${c.offset}`, { channel: c.name, enabled: en === void 0 ? "(not set)" : en ? "Enabled" : "Disabled", important: important ? "Yes" : "", publisher: str(c, "OwningPublisher"), lastWrite: lastWrite(c) }, "Enabled");
      if (important && en === 0) r.tone = "warn";
      return r;
    });
    rows.sort((a, b) => (b.cells.important ? 1 : 0) - (a.cells.important ? 1 : 0) || a.cells.channel.localeCompare(b.cells.channel));
    return table(
      "Event log channels",
      [col("channel", "Channel"), col("enabled", "State"), col("important", "Key log"), col("publisher", "Owning publisher", true), col("lastWrite", "Key last write (UTC)", true)],
      rows,
      ["Key logs for investigations are listed first. A disabled key log is highlighted; the key last-write time may show when it was changed."],
      base
    );
  }
};
var shellAndPs = {
  id: "software.shellopen",
  group: SW,
  section: "Security settings",
  label: "Exefile handler and PowerShell",
  description: "How .exe files are opened (hijack check), PowerShell versions and execution policy.",
  run(ctx) {
    const rows = [];
    const add = (path, value, label, warn) => {
      const k = ctx.hive.get(path);
      if (!k?.value(value)) return;
      const v = k.value(value);
      const s = v.type === 7 ? regMultiString(v.data()).join(", ") : str(k, value);
      const r = row(ctx, k, `${k.offset}:${value}`, { setting: label, value: s, key: `${path}\\${value || "(default)"}` }, value);
      if (warn?.(s)) r.tone = "warn";
      rows.push(r);
    };
    const normal = (s) => !/^"%1"\s*%\*$/.test(s.trim());
    add("Classes\\exefile\\shell\\open\\command", "", "exefile open command", normal);
    add("Classes\\exefile\\shell\\runas\\command", "", "exefile runas command", normal);
    add("Classes\\.exe", "", ".exe file class", (s) => s.toLowerCase() !== "exefile");
    add("Microsoft\\PowerShell\\1\\PowerShellEngine", "PowerShellVersion", "PowerShell 1/2 engine version");
    add("Microsoft\\PowerShell\\3\\PowerShellEngine", "PowerShellVersion", "PowerShell 3+ engine version");
    add("Microsoft\\PowerShell\\3\\PowerShellEngine", "PSCompatibleVersion", "Compatible versions");
    add("Microsoft\\PowerShell\\1\\ShellIds\\Microsoft.PowerShell", "ExecutionPolicy", "Execution policy (machine)", (s) => /bypass|unrestricted/i.test(s));
    add("Policies\\Microsoft\\Windows\\PowerShell", "ExecutionPolicy", "Execution policy (Group Policy)", (s) => /bypass|unrestricted/i.test(s));
    add("Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging", "EnableScriptBlockLogging", "Script block logging");
    add("Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging", "EnableModuleLogging", "Module logging");
    add("Policies\\Microsoft\\Windows\\PowerShell\\Transcription", "EnableTranscripting", "Transcription");
    add("Policies\\Microsoft\\Windows\\PowerShell\\Transcription", "OutputDirectory", "Transcript folder");
    if (!rows.length) return notFound("Exefile handler and PowerShell", "Classes\\exefile\\shell\\open\\command");
    return table("Exefile handler and PowerShell", [col("setting", "Setting"), col("value", "Value", true), col("key", "Key", true)], rows, ['The exefile open command should be "%1" %*. Anything else runs another program first (highlighted).']);
  }
};
var SOFTWARE_BOOKMARKS_2 = [
  tasks,
  startupApproved,
  ifeo,
  profiles,
  logon,
  networkList,
  appPaths,
  msi,
  defender,
  consent,
  volumes,
  syncRoots,
  evtChannels,
  shellAndPs
];

// src/plugins/registry/bookmarks/shellitems.ts
var ROOT_GUIDS = {
  "20D04FE0-3AEA-1069-A2D8-08002B30309D": "This PC",
  "59031A47-3F72-44A7-89C5-5595FE6B30EE": "User files",
  "F02C1A0D-BE21-4350-88B0-7367FC96EF3C": "Network",
  "208D2C60-3AEA-1069-A2D7-08002B30309D": "Network places",
  "450D8FBA-AD25-11D0-98A8-0800361B1103": "Documents",
  "645FF040-5081-101B-9F08-00AA002F954E": "Recycle Bin",
  "031E4825-7B94-4DC3-B131-E946B44C8DD5": "Libraries",
  "679F85CB-0220-4080-B29B-5540CC05AAB6": "Quick access",
  "26EE0668-A00A-44D7-9371-BEB064C98683": "Control Panel",
  "21EC2020-3AEA-1069-A2DD-08002B30309D": "Control Panel items",
  "B4BFCC3A-DB2C-424C-B029-7FE99A87C641": "Desktop",
  "374DE290-123F-4565-9164-39C4925E467B": "Downloads",
  "FDD39AD0-238F-46AF-ADB4-6C85480369C7": "Documents",
  "D3162B92-9365-467A-956B-92703ACA08AF": "Documents",
  "088E3905-0323-4B02-9826-5D99428E115F": "Downloads",
  "24AD3AD4-A569-4530-98E1-AB02F9417AA8": "Pictures",
  "3DFDF296-DBEC-4FB4-81D1-6A3438BCF4DE": "Music",
  "F86FA3AB-70D2-4FC7-9C99-FCBF05467F3A": "Videos",
  "0DB7E03F-FC29-4DC6-9020-FF41B59E513A": "3D Objects",
  "A8CDFF1C-4878-43BE-B5FD-F8091C1C60D0": "Documents",
  "018D5C66-4533-4307-9B53-224DE2ED1FE6": "OneDrive",
  "E31EA727-12ED-4702-820C-4B6445F92F1D": "OneDrive",
  "9E3995AB-1F9C-4F13-B827-48B24B6C7174": "User pinned",
  "5E591A74-DF96-48D3-8D67-1733BCEE28BA": "Delegate folder"
};
function knownFolder(guid) {
  return ROOT_GUIDS[guid.replace(/[{}]/g, "").toUpperCase()] || `{${guid.replace(/[{}]/g, "")}}`;
}
function beef0004Name(item) {
  for (let i = 4; i + 8 <= item.length; i += 2) {
    if (u32(item, i) !== 3203334148) continue;
    const start = i - 4;
    const size = u16(item, start);
    const version = u16(item, start + 2);
    if (size < 20 || start + size > item.length) return "";
    let o = 18;
    if (version >= 7) o += 2 + 8 + 8;
    if (version >= 3) o += 2;
    if (version >= 9) o += 4;
    if (version >= 8) o += 4;
    if (start + o >= start + size) return "";
    return utf16z(item.subarray(start + o, start + size));
  }
  return "";
}
function asciiZ(b) {
  const z = b.indexOf(0);
  return latin1(z >= 0 ? b.subarray(0, z) : b);
}
function fileEntryName(item, base = 0) {
  const long = beef0004Name(item);
  if (long) return long;
  const type = item[base + 2];
  const nameAt = base + 14;
  if (nameAt >= item.length) return "";
  return type & 4 ? utf16z(item.subarray(nameAt)) : asciiZ(item.subarray(nameAt));
}
function decodeItem(item) {
  const type = item.length > 2 ? item[2] : 0;
  const cls = type & 112;
  if (type === 31 && item.length >= 20) return { type, name: knownFolder(guidAt(item, 4)) };
  if (cls === 32) {
    const letter = asciiZ(item.subarray(3, Math.min(item.length, 23)));
    if (/^[A-Za-z]:\\?$/.test(letter)) return { type, name: letter.endsWith("\\") ? letter.slice(0, -1) : letter };
    if (item.length >= 20) return { type, name: knownFolder(guidAt(item, 4)) };
  }
  if (cls === 48) return { type, name: fileEntryName(item) };
  if (cls === 64) {
    const loc = asciiZ(item.subarray(5));
    return { type, name: loc };
  }
  if (type === 113 && item.length >= 30) return { type, name: knownFolder(guidAt(item, 14)) };
  if (type === 116 && latin1(item.subarray(4, 8)) === "CFSF") {
    const inner = item.subarray(6);
    return { type, name: fileEntryName(item) || fileEntryName(inner) };
  }
  if (type === 97) {
    const s = beef0004Name(item) || utf16z(item.subarray(Math.min(item.length, 44)));
    return { type, name: s };
  }
  const long = beef0004Name(item);
  return { type, name: long || `[shell item 0x${type.toString(16).padStart(2, "0")}]` };
}
function splitItems(d, start = 0) {
  const out2 = [];
  let o = start;
  while (o + 2 <= d.length) {
    const size = u16(d, o);
    if (size === 0) break;
    if (size < 3 || o + size > d.length) break;
    out2.push(d.subarray(o, o + size));
    o += size;
  }
  return out2;
}
function pidlPath(d, start = 0) {
  const parts = splitItems(d, start).map(decodeItem);
  const names = [];
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i];
    if (p.name === "This PC" && i + 1 < parts.length) continue;
    if ((p.name === "Network" || p.name === "Network places") && i + 1 < parts.length && parts[i + 1].name.startsWith("\\\\")) continue;
    if (p.name) names.push(p.name);
  }
  return names.join("\\").replace(/^([A-Za-z]:)\\\\/, "$1\\");
}

// src/plugins/registry/bookmarks/ntuser2.ts
var NU = "NTUSER";
var CV2 = "Software\\Microsoft\\Windows\\CurrentVersion";
var EXPLORER2 = `${CV2}\\Explorer`;
function mruValues(k) {
  const order = mruListEx(k);
  if (order.length) return order.map((n) => k.value(String(n))).filter((v) => !!v).map((v) => v);
  return k.values().filter((v) => /^\d+$/.test(v.name)).sort((a, b) => Number(a.name) - Number(b.name));
}
var runMru = {
  id: "ntuser.runmru",
  group: NU,
  section: "Execution",
  label: "RunMRU",
  description: "Commands typed into the Run dialog (Win+R), newest first.",
  run(ctx) {
    const path = `${EXPLORER2}\\RunMRU`;
    const k = ctx.hive.get(path);
    if (!k) return notFound("RunMRU", path);
    const order = mruList(k);
    const names = order.length ? order : k.values().map((v) => v.name).filter((n) => /^[a-z]$/i.test(n)).sort();
    const rows = names.filter((n) => k.value(n)).map((n, i) => row(ctx, k, n, { order: String(i), value: n, command: str(k, n).replace(/\\1$/, ""), lastWrite: i === 0 ? lastWrite(k) : "" }, n));
    return table("RunMRU", [col("order", "MRU order"), col("value", "Value"), col("command", "Command", true), col("lastWrite", "Key last write (UTC)", true)], rows, ['Order comes from MRUList (0 = most recent). The key last-write time is when the order-0 command was run. The trailing "\\1" Windows adds is removed.'], path);
  }
};
var typedUrls = {
  id: "ntuser.typedurls",
  group: NU,
  section: "Internet",
  label: "TypedURLs",
  description: "Addresses typed into Internet Explorer / File Explorer, with the time each was typed.",
  run(ctx) {
    const path = "Software\\Microsoft\\Internet Explorer\\TypedURLs";
    const k = ctx.hive.get(path);
    if (!k) return notFound("TypedURLs", path);
    const times = ctx.hive.get("Software\\Microsoft\\Internet Explorer\\TypedURLsTime");
    const vals = k.values().filter((v) => /^url\d+$/i.test(v.name)).sort((a, b) => Number(a.name.slice(3)) - Number(b.name.slice(3)));
    const rows = vals.map((v) => {
      const t = times?.value(v.name)?.data();
      return row(ctx, k, v.name, {
        value: v.name,
        url: str(k, v.name),
        typed: t && t.length >= 8 ? filetimeToString(filetimeFromBytes(t)) : "",
        lastWrite: v.name.toLowerCase() === "url1" ? lastWrite(k) : ""
      }, v.name);
    });
    return table(
      "TypedURLs",
      [col("value", "Value"), col("url", "URL / path", true), col("typed", "Typed (UTC)", true), col("lastWrite", "Key last write (UTC)", true)],
      rows,
      [
        'url1 is the most recent. "Typed" comes from TypedURLsTime (Windows 8 and later).',
        "The key last write is shown on url1 only: when nothing else changed the key, it is when url1 was typed (Windows Registry Forensics, ch. 4). Some malware also writes to this key."
      ],
      path
    );
  }
};
function exeAndPidl(d) {
  const exe = utf16z(d);
  const start = (exe.length + 1) * 2;
  return { exe, path: start < d.length ? pidlPath(d, start) : "" };
}
var comDlg = {
  id: "ntuser.comdlg32",
  group: NU,
  section: "Files and folders",
  label: "Open / Save dialog history",
  description: "Files opened or saved through Windows file dialogs (OpenSavePidlMRU) and the programs and folders used (LastVisitedPidlMRU).",
  run(ctx) {
    const base = `${EXPLORER2}\\ComDlg32`;
    const k = ctx.hive.get(base);
    if (!k) return notFound("Open / Save dialog history", base);
    const rows = [];
    const osp = k.subkey("OpenSavePidlMRU") || k.subkey("OpenSaveMRU");
    for (const ext of osp?.subkeys() || []) {
      mruValues(ext).forEach((v, i) => {
        const isPidl = osp.name === "OpenSavePidlMRU";
        rows.push(row(ctx, ext, `${ext.offset}:${v.name}`, {
          list: "Opened / saved",
          ext: ext.name,
          order: String(i),
          program: "",
          path: isPidl ? pidlPath(v.data()) : str(ext, v.name),
          lastWrite: i === 0 ? lastWrite(ext) : ""
        }, v.name));
      });
    }
    for (const [name, label] of [["LastVisitedPidlMRU", "Last folder per program"], ["LastVisitedPidlMRULegacy", "Last folder per program (legacy)"], ["FirstFolder", "First folder per program"]]) {
      const lk = k.subkey(name);
      if (!lk) continue;
      mruValues(lk).forEach((v, i) => {
        const r = exeAndPidl(v.data());
        rows.push(row(ctx, lk, `${lk.offset}:${v.name}`, { list: label, ext: "", order: String(i), program: r.exe, path: r.path, lastWrite: i === 0 ? lastWrite(lk) : "" }, v.name));
      });
    }
    const cid = k.subkey("CIDSizeMRU");
    if (cid) {
      mruValues(cid).forEach((v, i) => {
        rows.push(row(ctx, cid, `${cid.offset}:${v.name}`, { list: "Programs that used a dialog", ext: "", order: String(i), program: utf16z(v.data()), path: "", lastWrite: i === 0 ? lastWrite(cid) : "" }, v.name));
      });
    }
    const lv = k.subkey("LastVisitedMRU");
    if (lv) {
      const order = mruList(lv);
      order.forEach((n, i) => {
        const v = lv.value(n);
        if (!v) return;
        const parts = decodeValue(v.type, v.data()).full.split("\0");
        rows.push(row(ctx, lv, `${lv.offset}:${n}`, { list: "Last folder per program (XP)", ext: "", order: String(i), program: parts[0] || "", path: parts[1] || "", lastWrite: i === 0 ? lastWrite(lv) : "" }, n));
      });
    }
    return table(
      "Open / Save dialog history",
      [col("list", "List"), col("ext", "Extension"), col("order", "MRU order"), col("program", "Program"), col("path", "Path", true), col("lastWrite", "Key last write (UTC)", true)],
      rows,
      [
        "Paths are rebuilt from shell items (PIDLs). Items the decoder does not know are shown as [shell item 0xNN]; the raw bytes are in the hex pane.",
        "MRU order 0 is the most recent in each list; the key last-write time applies to that entry only."
      ],
      base
    );
  }
};
var recentApps = {
  id: "ntuser.recentapps",
  group: NU,
  section: "Execution",
  label: "RecentApps",
  description: "Apps launched with launch counts and last access, plus the files each opened (Windows 10 early builds).",
  run(ctx) {
    const path = `${CV2}\\Search\\RecentApps`;
    const k = ctx.hive.get(path);
    if (!k) return notFound("RecentApps", path);
    const rows = [];
    for (const a of k.subkeys()) {
      const app = str(a, "AppId") || str(a, "AppPath");
      rows.push(row(ctx, a, `${a.offset}`, { app, item: "", count: a.value("LaunchCount") ? String(num(a, "LaunchCount")) : "", last: qwordTime(a, "LastAccessedTime") }, "LastAccessedTime"));
      for (const it of a.subkey("RecentItems")?.subkeys() || []) {
        rows.push(row(ctx, it, `${it.offset}`, { app, item: str(it, "Path") || str(it, "DisplayName"), count: "", last: qwordTime(it, "LastAccessedTime") }, "LastAccessedTime"));
      }
    }
    rows.sort((a, b) => b.cells.last.localeCompare(a.cells.last));
    return table("RecentApps", [col("app", "App", true), col("item", "Recent file", true), col("count", "Launch count"), col("last", "Last accessed (UTC)", true)], rows, ["Rows with a file are recent items of that app."], path);
  }
};
var featureUsage = {
  id: "ntuser.featureusage",
  group: NU,
  section: "Execution",
  label: "FeatureUsage (taskbar)",
  description: "How often each app was launched from, switched to, or had its jump list opened on the taskbar.",
  run(ctx) {
    const path = `${EXPLORER2}\\FeatureUsage`;
    const k = ctx.hive.get(path);
    if (!k) return notFound("FeatureUsage", path);
    const rows = [];
    const labels = { AppLaunch: "Launched from taskbar", AppSwitched: "Switched to", ShowJumpView: "Jump list opened", AppBadgeUpdated: "Badge updated", TrayButtonClicked: "Tray button clicked" };
    for (const sub of k.subkeys()) {
      for (const v of sub.values()) {
        rows.push(row(ctx, sub, `${sub.offset}:${v.name}`, { kind: labels[sub.name] || sub.name, app: v.name, count: String(num(sub, v.name) ?? ""), lastWrite: lastWrite(sub) }, v.name));
      }
    }
    rows.sort((a, b) => a.cells.kind.localeCompare(b.cells.kind) || Number(b.cells.count) - Number(a.cells.count));
    return table("FeatureUsage", [col("kind", "Counter"), col("app", "App", true), col("count", "Count"), col("lastWrite", "Key last write (UTC)", true)], rows, ["Counts are totals since the counter was created; there is no time per app."], path);
  }
};
var mountPoints = {
  id: "ntuser.mountpoints2",
  group: NU,
  section: "Devices",
  label: "MountPoints2",
  description: "Volumes and network shares this user opened, with the last time each key changed.",
  run(ctx) {
    const path = `${EXPLORER2}\\MountPoints2`;
    const k = ctx.hive.get(path);
    if (!k) return notFound("MountPoints2", path);
    const rows = k.subkeys().map((m) => {
      let kind = "Other";
      let decoded = m.name;
      if (/^\{[0-9a-f-]{36}\}$/i.test(m.name)) kind = "Volume GUID";
      else if (m.name.startsWith("##")) {
        kind = "Network share";
        decoded = m.name.replace(/#/g, "\\");
      } else if (/^[A-Z]$/i.test(m.name)) kind = "Drive letter";
      const label = str(m, "_LabelFromReg") || str(m, "_LabelFromDesktopINI");
      return row(ctx, m, `${m.offset}`, { kind, name: decoded, label, lastWrite: lastWrite(m) });
    });
    rows.sort((a, b) => b.cells.lastWrite.localeCompare(a.cells.lastWrite));
    return table("MountPoints2", [col("kind", "Kind"), col("name", "Mount point", true), col("label", "Label"), col("lastWrite", "Key last write (UTC)", true)], rows, ["Match volume GUIDs with MountedDevices in SYSTEM to find the device. The last-write time is usually the last time the user opened it."], path);
  }
};
var mappedDrives = {
  id: "ntuser.mappeddrives",
  group: NU,
  section: "Network",
  label: "Mapped network drives",
  description: "Persistent mapped drives (Network) and the Map Network Drive history.",
  run(ctx) {
    const rows = [];
    for (const d of ctx.hive.get("Network")?.subkeys() || []) {
      rows.push(row(ctx, d, `${d.offset}`, { source: "Mapped drive", drive: `${d.name}:`, remote: str(d, "RemotePath"), user: str(d, "UserName"), provider: str(d, "ProviderName"), lastWrite: lastWrite(d) }, "RemotePath"));
    }
    const mru = ctx.hive.get(`${EXPLORER2}\\Map Network Drive MRU`);
    if (mru) {
      mruList(mru).forEach((n, i) => {
        if (mru.value(n)) rows.push(row(ctx, mru, `mru:${n}`, { source: `Map Network Drive MRU #${i}`, drive: "", remote: str(mru, n), user: "", provider: "", lastWrite: i === 0 ? lastWrite(mru) : "" }, n));
      });
    }
    if (!rows.length) return notFound("Mapped network drives", "Network");
    return table("Mapped network drives", [col("source", "Source"), col("drive", "Drive"), col("remote", "Remote path", true), col("user", "User name"), col("provider", "Provider"), col("lastWrite", "Key last write (UTC)", true)], rows);
  }
};
var rdp = {
  id: "ntuser.rdp",
  group: NU,
  section: "Network",
  label: "Remote Desktop history",
  description: "Computers this user connected to with Remote Desktop, with the user name hint.",
  run(ctx) {
    const base = "Software\\Microsoft\\Terminal Server Client";
    const rows = [];
    const def = ctx.hive.get(`${base}\\Default`);
    for (const v of (def?.values() || []).filter((x) => /^MRU\d+$/i.test(x.name)).sort((a, b) => Number(a.name.slice(3)) - Number(b.name.slice(3)))) {
      rows.push(row(ctx, def, v.name, { source: v.name, server: str(def, v.name), user: "", lastWrite: v.name.toUpperCase() === "MRU0" ? lastWrite(def) : "" }, v.name));
    }
    for (const s of ctx.hive.get(`${base}\\Servers`)?.subkeys() || []) {
      rows.push(row(ctx, s, `${s.offset}`, { source: "Servers", server: s.name, user: str(s, "UsernameHint"), lastWrite: lastWrite(s) }, "UsernameHint"));
    }
    if (!rows.length) return notFound("Remote Desktop history", `${base}\\Default`);
    return table("Remote Desktop history", [col("source", "Source"), col("server", "Computer", true), col("user", "User name hint"), col("lastWrite", "Key last write (UTC)", true)], rows, ["MRU0 is the most recent. A Servers key's last-write time is usually the last connection to it."]);
  }
};
function officeKeys(ctx) {
  const office = ctx.hive.get("Software\\Microsoft\\Office");
  return (office?.subkeys() || []).filter((k) => /^\d+\.\d+$/.test(k.name)).map((k) => ({ ver: k.name, key: k }));
}
var OFFICE_VERSIONS = { "11.0": "2003", "12.0": "2007", "14.0": "2010", "15.0": "2013", "16.0": "2016 / 2019 / 365" };
function parseOfficeMru(s) {
  const star = s.indexOf("*");
  const t = /\[T([0-9A-F]{16})\]/i.exec(s);
  return { time: t ? filetimeToString(BigInt("0x" + t[1])) : "", path: star >= 0 ? s.slice(star + 1) : s };
}
var officeMru = {
  id: "ntuser.officemru",
  group: NU,
  section: "Files and folders",
  label: "Office recent files",
  description: "Files and folders recently opened in Word, Excel, PowerPoint and other Office apps, with times.",
  run(ctx) {
    const rows = [];
    for (const { ver, key } of officeKeys(ctx)) {
      for (const app of key.subkeys()) {
        const lists = [];
        for (const n of ["File MRU", "Place MRU"]) {
          const direct = app.subkey(n);
          if (direct) lists.push([direct, n]);
        }
        for (const u of app.subkey("User MRU")?.subkeys() || []) {
          for (const n of ["File MRU", "Place MRU"]) {
            const k = u.subkey(n);
            if (k) lists.push([k, `${n} (${u.name})`]);
          }
        }
        for (const [k, list] of lists) {
          for (const v of k.values().filter((x) => /^Item \d+$/i.test(x.name)).sort((a, b) => Number(a.name.slice(5)) - Number(b.name.slice(5)))) {
            const m = parseOfficeMru(str(k, v.name));
            rows.push(row(ctx, k, `${k.offset}:${v.name}`, { version: `${ver} (${OFFICE_VERSIONS[ver] || "?"})`, app: app.name, list, item: v.name, path: m.path, time: m.time }, v.name));
          }
        }
      }
    }
    if (!rows.length) return notFound("Office recent files", "Software\\Microsoft\\Office");
    rows.sort((a, b) => b.cells.time.localeCompare(a.cells.time));
    return table("Office recent files", [col("version", "Office"), col("app", "App"), col("list", "List"), col("item", "Item"), col("path", "Path", true), col("time", "Last opened (UTC)", true)], rows, ["Times come from the [T...] field in each entry. The User MRU key name is the signed-in account (e.g. LiveId_...)."]);
  }
};
function safeDecode(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}
var officeTrust = {
  id: "ntuser.officetrust",
  group: NU,
  section: "Files and folders",
  label: "Office trusted documents",
  description: "Documents where the user clicked Enable Editing or Enable Content (macros), with the time.",
  run(ctx) {
    const rows = [];
    for (const { ver, key } of officeKeys(ctx)) {
      for (const app of key.subkeys()) {
        const k = app.subkey("Security")?.subkey("Trusted Documents")?.subkey("TrustRecords");
        if (!k) continue;
        for (const v of k.values()) {
          const d = v.data();
          const flag = d.length >= 4 ? u32(d, d.length - 4) : 0;
          const r = row(ctx, k, `${k.offset}:${v.name}`, {
            version: ver,
            app: app.name,
            document: safeDecode(v.name.replace(/^file:\/\/\//i, "").replace(/\//g, "\\")),
            trusted: d.length >= 8 ? filetimeToString(filetimeFromBytes(d)) : "",
            action: flag === 2147483647 ? "Enabled content (macros)" : "Enabled editing",
            flag: `0x${flag.toString(16).toUpperCase().padStart(8, "0")}`
          }, v.name);
          if (flag === 2147483647) r.tone = "warn";
          rows.push(r);
        }
      }
    }
    if (!rows.length) return notFound("Office trusted documents", "Software\\Microsoft\\Office\\<version>\\<app>\\Security\\Trusted Documents\\TrustRecords");
    rows.sort((a, b) => b.cells.trusted.localeCompare(a.cells.trusted));
    return table("Office trusted documents", [col("version", "Office"), col("app", "App"), col("document", "Document", true), col("trusted", "Trusted at (UTC)", true), col("action", "Action"), col("flag", "Last DWORD", true)], rows, ["A last DWORD of 0x7FFFFFFF means the user enabled macros (highlighted); other values are Enable Editing."]);
  }
};
var officeIds = {
  id: "ntuser.officeidentity",
  group: NU,
  section: "Accounts",
  label: "Office signed-in accounts",
  description: "Email addresses and names of accounts signed in to Office.",
  run(ctx) {
    const rows = [];
    for (const { ver, key } of officeKeys(ctx)) {
      const ids = key.subkey("Common")?.subkey("Identity");
      if (!ids) continue;
      for (const i of ids.subkey("Identities")?.subkeys() || []) {
        rows.push(row(ctx, i, `${i.offset}`, { version: ver, email: str(i, "EmailAddress") || str(i, "SignInName"), name: str(i, "FriendlyName"), provider: str(i, "ProviderId"), id: i.name, lastWrite: lastWrite(i) }, "EmailAddress"));
      }
      if (ids.value("ADUserName")) rows.push(row(ctx, ids, "ad", { version: ver, email: str(ids, "ADUserName"), name: "", provider: "Active Directory", id: "", lastWrite: lastWrite(ids) }, "ADUserName"));
    }
    if (!rows.length) return notFound("Office signed-in accounts", "Software\\Microsoft\\Office\\<version>\\Common\\Identity");
    return table("Office signed-in accounts", [col("version", "Office"), col("email", "Email / sign-in"), col("name", "Name"), col("provider", "Provider"), col("id", "Identity key", true), col("lastWrite", "Key last write (UTC)", true)], rows);
  }
};
var startupApproved2 = {
  id: "ntuser.startupapproved",
  group: NU,
  section: "Persistence",
  label: "Startup programs (enabled/disabled)",
  description: "Whether each of this user's startup entries is enabled, and when it was disabled.",
  run(ctx) {
    const rows = [];
    if (!startupApprovedRows(ctx, CV2, rows)) return notFound("Startup programs", `${EXPLORER2}\\StartupApproved`);
    return table("Startup programs (user)", STARTUP_COLUMNS, rows, ["An odd first byte means the entry was turned off; the time is when."]);
  }
};
var consent2 = {
  id: "ntuser.consent",
  group: NU,
  section: "Execution",
  label: "Microphone, webcam and location use",
  description: "Apps this user ran that used the microphone, webcam, location and other capabilities, with times.",
  run(ctx) {
    const rows = [];
    if (!consentRows(ctx, CV2, rows)) return notFound("Capability use", `${CV2}\\CapabilityAccessManager\\ConsentStore`);
    rows.sort((a, b) => b.cells.start.localeCompare(a.cells.start));
    return table("Microphone, webcam and location use (user)", CONSENT_COLUMNS, rows, [CONSENT_NOTE]);
  }
};
var taskband = {
  id: "ntuser.taskband",
  group: NU,
  section: "Execution",
  label: "Pinned taskbar items",
  description: "Shortcuts pinned to the taskbar, read from Taskband\\Favorites.",
  run(ctx) {
    const path = `${EXPLORER2}\\Taskband`;
    const k = ctx.hive.get(path);
    if (!k) return notFound("Pinned taskbar items", path);
    const fav = k.value("Favorites");
    const rows = [];
    if (fav) {
      const seen = /* @__PURE__ */ new Set();
      for (const s of utf16Strings(fav.data(), 5)) {
        if (!/\.lnk$/i.test(s) || seen.has(s.toLowerCase())) continue;
        seen.add(s.toLowerCase());
        rows.push(row(ctx, k, `${rows.length}`, { order: String(rows.length), item: s }, "Favorites"));
      }
    }
    const resolve = k.value("FavoritesResolve");
    const notes = [`Key last write (UTC) ${lastWrite(k)}: the last time the pinned items changed.`];
    if (resolve) notes.push("FavoritesResolve holds the link targets; open the value to see its bytes.");
    return table("Pinned taskbar items", [col("order", "Order"), col("item", "Shortcut")], rows, notes, path);
  }
};
var appCompatFlags = {
  id: "ntuser.appcompatflags",
  group: NU,
  section: "Execution",
  label: "AppCompatFlags",
  description: "Programs recorded by the Program Compatibility Assistant, and programs set to run in compatibility mode or as admin.",
  run(ctx) {
    const base = "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags";
    const rows = [];
    for (const [sub, label] of [["Compatibility Assistant\\Store", "PCA store"], ["Compatibility Assistant\\Persisted", "PCA persisted"], ["Layers", "Layers"]]) {
      const k = ctx.hive.get(`${base}\\${sub}`);
      if (!k) continue;
      for (const v of k.values()) {
        rows.push(row(ctx, k, `${k.offset}:${v.name}`, { source: label, program: v.name, data: sub === "Layers" ? str(k, v.name) : "", lastWrite: lastWrite(k) }, v.name));
      }
    }
    if (!rows.length) return notFound("AppCompatFlags", base);
    return table("AppCompatFlags", [col("source", "Source"), col("program", "Program", true), col("data", "Compatibility flags", true), col("lastWrite", "Key last write (UTC)", true)], rows, ["A PCA entry means the program ran on this system. Layers flags like RUNASADMIN show settings chosen for a program."], base);
  }
};
var sysinternals = {
  id: "ntuser.sysinternals",
  group: NU,
  section: "Execution",
  label: "Sysinternals tools run",
  description: "Sysinternals tools whose license was accepted by this user (EulaAccepted), which means they ran.",
  run(ctx) {
    const path = "Software\\Sysinternals";
    const k = ctx.hive.get(path);
    if (!k) return notFound("Sysinternals tools run", path);
    const rows = k.subkeys().map((t) => row(ctx, t, `${t.offset}`, { tool: t.name, eula: t.value("EulaAccepted") ? num(t, "EulaAccepted") ? "Yes" : "No" : "", lastWrite: lastWrite(t) }, "EulaAccepted"));
    rows.sort((a, b) => b.cells.lastWrite.localeCompare(a.cells.lastWrite));
    return table("Sysinternals tools run", [col("tool", "Tool"), col("eula", "EULA accepted"), col("lastWrite", "Key last write (UTC, usually first run)", true)], rows, ["Tools like PsExec, ProcDump and SDelete are common in attacks. Copies of these tools renamed by an attacker still write their usual key name."], path);
  }
};
var regedit = {
  id: "ntuser.regedit",
  group: NU,
  section: "Execution",
  label: "Regedit last key and favorites",
  description: "The last key this user had open in Registry Editor, and their regedit favorites.",
  run(ctx) {
    const path = `${CV2}\\Applets\\Regedit`;
    const k = ctx.hive.get(path);
    if (!k) return notFound("Regedit last key", path);
    const rows = [];
    if (k.value("LastKey")) rows.push(row(ctx, k, "LastKey", { kind: "Last key viewed", name: "", value: str(k, "LastKey"), lastWrite: lastWrite(k) }, "LastKey"));
    const fav = k.subkey("Favorites");
    for (const v of fav?.values() || []) rows.push(row(ctx, fav, `fav:${v.name}`, { kind: "Favorite", name: v.name, value: str(fav, v.name), lastWrite: lastWrite(fav) }, v.name));
    return table("Regedit last key and favorites", [col("kind", "Kind"), col("name", "Name"), col("value", "Key", true), col("lastWrite", "Key last write (UTC)", true)], rows, ["The key last-write time is about when regedit was last closed."], path);
  }
};
var shellFolders = {
  id: "ntuser.shellfolders",
  group: NU,
  section: "Files and folders",
  label: "User shell folders",
  description: "Where this user's Desktop, Documents, Downloads and other folders point, including redirection to OneDrive or a server.",
  run(ctx) {
    const path = `${EXPLORER2}\\User Shell Folders`;
    const k = ctx.hive.get(path);
    if (!k) return notFound("User shell folders", path);
    const rows = k.values().map((v) => {
      const val = str(k, v.name);
      const r = row(ctx, k, v.name, { folder: v.name, path: val }, v.name);
      if (!/^%USERPROFILE%/i.test(val) && !/^%(APPDATA|LOCALAPPDATA)%/i.test(val)) r.tone = "warn";
      return r;
    });
    return table("User shell folders", [col("folder", "Folder"), col("path", "Points to", true)], rows, [`Folders that point outside the profile (e.g. OneDrive, a network share) are highlighted. Key last write ${lastWrite(k)}.`], path);
  }
};
var NTUSER_BOOKMARKS_2 = [
  runMru,
  typedUrls,
  comDlg,
  recentApps,
  featureUsage,
  mountPoints,
  mappedDrives,
  rdp,
  officeMru,
  officeTrust,
  officeIds,
  startupApproved2,
  consent2,
  taskband,
  appCompatFlags,
  sysinternals,
  regedit,
  shellFolders
];

// src/plugins/registry/bookmarks/sam.ts
var ACB_FLAGS = [
  [1, "Disabled"],
  [2, "Home directory required"],
  [4, "Password not required"],
  [8, "Temporary duplicate account"],
  [16, "Normal user account"],
  [32, "MNS logon account"],
  [64, "Interdomain trust account"],
  [128, "Workstation trust account"],
  [256, "Server trust account"],
  [512, "Password does not expire"],
  [1024, "Locked out"]
];
var NEVER = 0x7fffffffffffffffn;
function samTime(v, o) {
  if (v.byteLength < o + 8) return "";
  const t = v.getBigUint64(o, true);
  if (t === 0n || t === NEVER) return "Never";
  return filetimeToString(t);
}
function hashPresent(v, entry) {
  if (v.length < entry + 8) return "";
  const dv2 = new DataView(v.buffer, v.byteOffset, v.byteLength);
  const off = dv2.getUint32(entry, true) + 204;
  const len = dv2.getUint32(entry + 4, true);
  if (len === 0) return "No";
  if (len < 4 || off + len > v.length) return "";
  const rev = dv2.getUint16(off + 2, true);
  if (rev === 1) return len >= 20 ? "Yes" : "No";
  if (rev === 2) return len > 24 ? "Yes" : "No";
  return "";
}
function vString(v, entry) {
  if (v.length < entry + 8) return "";
  const dv2 = new DataView(v.buffer, v.byteOffset, v.byteLength);
  const off = dv2.getUint32(entry, true) + 204;
  const len = dv2.getUint32(entry + 4, true);
  if (len === 0 || off + len > v.length) return "";
  return utf16(v.subarray(off, off + len));
}
function userRow(ctx, u, nameByRid, created) {
  const rid = parseInt(u.name, 16);
  const f = u.value("F")?.data() || new Uint8Array(0);
  const v = u.value("V")?.data() || new Uint8Array(0);
  const fv = new DataView(f.buffer, f.byteOffset, f.byteLength);
  const flags = f.length >= 58 ? fv.getUint16(56, true) : 0;
  const hint = u.value("UserPasswordHint");
  return row(ctx, u, u.name, {
    rid: String(rid),
    user: vString(v, 12) || nameByRid.get(rid) || "",
    fullName: vString(v, 24),
    comment: vString(v, 36),
    created: created.get(rid) || "",
    keyWrite: lastWrite(u),
    password: hashPresent(v, 168),
    lastLogin: samTime(fv, 8),
    pwdLastSet: samTime(fv, 24),
    expires: samTime(fv, 32),
    lastFailed: samTime(fv, 40),
    logins: f.length >= 68 ? String(fv.getUint16(66, true)) : "",
    failed: f.length >= 66 ? String(fv.getUint16(64, true)) : "",
    flags: ACB_FLAGS.filter(([b]) => flags & b).map(([, n]) => n).join(", "),
    hint: hint ? utf16z(hint.data()) : "",
    state: ""
  }, "F");
}
function readSid(d, o) {
  if (o + 8 > d.length) return void 0;
  const count = d[o + 1];
  const len = 8 + count * 4;
  if (d[o] !== 1 || count > 15 || o + len > d.length) return void 0;
  let auth = 0;
  for (let i = 2; i < 8; i++) auth = auth * 256 + d[o + i];
  const dv2 = new DataView(d.buffer, d.byteOffset, d.byteLength);
  const subs = [];
  for (let i = 0; i < count; i++) subs.push(dv2.getUint32(o + 8 + i * 4, true));
  return { sid: `S-1-${auth}${subs.map((x) => `-${x}`).join("")}`, len };
}
function parseAliasC(c) {
  if (c.length < 52) return void 0;
  const dv2 = new DataView(c.buffer, c.byteOffset, c.byteLength);
  const u = (o) => dv2.getUint32(o, true);
  const s = (o, l) => 52 + o + l <= c.length ? utf16(c.subarray(52 + o, 52 + o + l)) : "";
  const members = [];
  let p = 52 + u(40);
  const end = Math.min(c.length, p + u(44));
  for (let i = 0; i < u(48) && p < end; i++) {
    const r = readSid(c, p);
    if (!r) break;
    members.push(r.sid);
    p += r.len;
  }
  return { name: s(u(16), u(20)), comment: s(u(28), u(32)), members };
}
var groups = {
  id: "sam.groups",
  section: "Accounts",
  group: "SAM",
  label: "Group membership",
  description: "Local groups (Builtin and Account aliases) and their members.",
  run(ctx) {
    const users2 = ctx.hive.get("SAM\\Domains\\Account\\Users\\Names");
    const nameByRid = /* @__PURE__ */ new Map();
    for (const n of users2?.subkeys() || []) {
      const def = n.value("");
      if (def) nameByRid.set(def.type >>> 0, n.name);
    }
    const av = ctx.hive.get("SAM\\Domains\\Account")?.value("V")?.data();
    const machine = av && av.length >= 24 ? readSid(av, av.length - 24)?.sid : void 0;
    const rows = [];
    let found = false;
    for (const [domain, path] of [["Builtin", "SAM\\Domains\\Builtin\\Aliases"], ["Account", "SAM\\Domains\\Account\\Aliases"]]) {
      const k = ctx.hive.get(path);
      if (!k) continue;
      found = true;
      for (const a of k.subkeys()) {
        const c = a.value("C");
        if (!c) continue;
        const g = parseAliasC(c.data());
        if (!g) continue;
        const members = g.members.map((sid) => {
          const n = machine && sid.startsWith(`${machine}-`) ? nameByRid.get(parseInt(sid.slice(machine.length + 1), 10)) : void 0;
          return n ? `${n} (${sid})` : sid;
        });
        const r = row(ctx, a, `${a.offset}`, {
          domain,
          group: g.name,
          rid: String(parseInt(a.name, 16)),
          count: String(g.members.length),
          members: members.join(", "),
          comment: g.comment,
          lastWrite: lastWrite(a)
        }, "C");
        if (g.name === "Administrators" && g.members.length > 1) r.tone = "warn";
        rows.push(r);
      }
    }
    if (!found) return notFound("Group membership", "SAM\\Domains\\Builtin\\Aliases");
    return table(
      "Group membership",
      [
        { key: "domain", label: "Domain" },
        { key: "group", label: "Group" },
        { key: "rid", label: "RID" },
        { key: "count", label: "Members" },
        { key: "members", label: "Member SIDs", mono: true },
        { key: "comment", label: "Comment" },
        { key: "lastWrite", label: "Group key last write (UTC)", mono: true }
      ],
      rows,
      [
        machine ? `Members are read from each group's C value. This computer's SID is ${machine}; its accounts are named from Users\\Names in this hive. Domain and well-known SIDs are shown as SIDs.` : "Members are read from each group's C value. The computer SID could not be read, so members are shown as SIDs only.",
        "The group key last write is when the group last changed, for example when a member was added or removed."
      ]
    );
  }
};
var users = {
  id: "sam.users",
  section: "Accounts",
  group: "SAM",
  label: "User accounts",
  description: "Local accounts with RID, last login, password change and login counts.",
  run(ctx) {
    const path = "SAM\\Domains\\Account\\Users";
    const k = ctx.hive.get(path);
    if (!k) return notFound("User accounts", path);
    const names = k.subkey("Names");
    const created = /* @__PURE__ */ new Map();
    const nameByRid = /* @__PURE__ */ new Map();
    for (const n of names?.subkeys() || []) {
      const def = n.value("");
      if (def) {
        created.set(def.type >>> 0, lastWrite(n));
        nameByRid.set(def.type >>> 0, n.name);
      }
    }
    const rows = [];
    const live = /* @__PURE__ */ new Set();
    for (const u of k.subkeys()) {
      if (!/^[0-9A-F]{8}$/i.test(u.name)) continue;
      live.add(parseInt(u.name, 16));
      rows.push(userRow(ctx, u, nameByRid, created));
    }
    const scan = scanDeleted(ctx.hive);
    const delNames = /* @__PURE__ */ new Map();
    for (const d of scan.keys) {
      const def = d.value("");
      if (def && d.parentOffset === names?.offset) delNames.set(def.type >>> 0, d.name);
    }
    let deletedCount = 0;
    for (const d of scan.keys) {
      if (!/^[0-9A-F]{8}$/i.test(d.name) || !d.value("F") || !d.value("V")) continue;
      const rid = parseInt(d.name, 16);
      if (live.has(rid)) continue;
      const r = userRow(ctx, d, new Map([...delNames, ...nameByRid]), created);
      r.cells.state = "Deleted (recovered)";
      r.tone = "deleted";
      rows.push(r);
      deletedCount++;
    }
    return table(
      "User accounts",
      [
        { key: "rid", label: "RID" },
        { key: "user", label: "User name" },
        { key: "fullName", label: "Full name" },
        { key: "comment", label: "Comment" },
        { key: "created", label: "Created or last renamed (UTC)", mono: true },
        { key: "keyWrite", label: "User key last write (UTC)", mono: true },
        { key: "password", label: "Password set" },
        { key: "lastLogin", label: "Last login (UTC)", mono: true },
        { key: "pwdLastSet", label: "Password last set (UTC)", mono: true },
        { key: "expires", label: "Account expires", mono: true },
        { key: "lastFailed", label: "Last failed login (UTC)", mono: true },
        { key: "logins", label: "Login count" },
        { key: "failed", label: "Failed count" },
        { key: "flags", label: "Account flags" },
        { key: "hint", label: "Password hint" },
        { key: "state", label: "State" }
      ],
      rows,
      [
        "Times come from the F value; names and comments from the V value.",
        '"Created or last renamed" is the last-write time of the Names\\<user> key. That key is named after the account, so renaming the account gives it a new key and this time becomes the rename time. A rename also updates the user key last write (Windows Registry Forensics, ch. 3); compare it with the ProfileList key in SOFTWARE.',
        '"Password set" says only whether an NT password hash is stored (Yes / No); the hash itself is never read out.',
        '"Password not required" means password length and complexity policy does not apply to the account. It does not mean the account has no password.',
        "Password hashes are not extracted.",
        "Password hint is the UserPasswordHint value, typed by the user. People sometimes type the password itself here (Ch. 3).",
        deletedCount ? `${deletedCount} deleted user key(s) were recovered from unallocated space and are marked "Deleted (recovered)". Their values may be partly overwritten; check them in Deleted entries.` : "No deleted user keys were recovered from unallocated space."
      ],
      path
    );
  }
};
var SAM_BOOKMARKS = [users, groups];

// src/plugins/registry/bookmarks/persistence.ts
var NT2 = "Microsoft\\Windows NT\\CurrentVersion";
var CV3 = "Microsoft\\Windows\\CurrentVersion";
var VIEWS = [["", "64-bit / native"], ["WOW6432Node\\", "32-bit"]];
function clsidInfo(ctx, prefix, clsid) {
  const k = ctx.hive.get(`${prefix}Classes\\CLSID\\${clsid}`) || ctx.hive.get(`Classes\\CLSID\\${clsid}`);
  return { name: str(k, ""), dll: str(k?.subkey("InprocServer32"), ""), key: k };
}
function hasPath(dll) {
  return /[\\/]/.test(dll);
}
var appCompatSdb = {
  id: "software.shimdb",
  group: "SOFTWARE",
  section: "Persistence",
  label: "Installed shim databases",
  description: 'AppCompatFlags Custom and InstalledSDB: programs "fixed" by a shim database (.sdb), a known persistence method.',
  run(ctx) {
    const base = `${NT2}\\AppCompatFlags`;
    const custom = ctx.hive.get(`${base}\\Custom`);
    const installed2 = ctx.hive.get(`${base}\\InstalledSDB`);
    if (!custom && !installed2) return notFound("Installed shim databases", `${base}\\Custom, InstalledSDB`);
    const rows = [];
    const used = /* @__PURE__ */ new Set();
    const sdbRow = (guid) => installed2?.subkey(guid);
    for (const app of custom?.subkeys() || []) {
      for (const v of app.values()) {
        const guid = v.name.replace(/\.sdb$/i, "");
        used.add(guid.toLowerCase());
        const db = sdbRow(guid);
        const r = row(ctx, app, `${app.offset}:${v.name}`, {
          program: app.name,
          entry: v.name,
          path: str(db, "DatabasePath"),
          description: str(db, "DatabaseDescription"),
          installed: qwordTime(db, "DatabaseInstallTimeStamp"),
          lastWrite: lastWrite(app)
        }, v.name);
        r.tone = "warn";
        rows.push(r);
      }
    }
    for (const db of installed2?.subkeys() || []) {
      if (used.has(db.name.toLowerCase())) continue;
      rows.push(row(ctx, db, `${db.offset}`, {
        program: "",
        entry: db.name,
        path: str(db, "DatabasePath"),
        description: str(db, "DatabaseDescription"),
        installed: qwordTime(db, "DatabaseInstallTimeStamp"),
        lastWrite: lastWrite(db)
      }, "DatabasePath"));
    }
    return table(
      "Installed shim databases",
      [
        col("program", "Program (Custom subkey)"),
        col("entry", "Database entry", true),
        col("path", "Database path", true),
        col("description", "Description"),
        col("installed", "DatabaseInstallTimeStamp (FILETIME, time zone not documented)", true),
        col("lastWrite", "Key last write (UTC)", true)
      ],
      rows,
      [
        'Each Custom\\<program> value names a database under InstalledSDB. The program is "fixed" by that .sdb file every time it runs. Microsoft uses this for real patches, and malware has used it to persist (Ch. 3).',
        "DatabaseInstallTimeStamp is shown as a FILETIME with no time zone tag, because Microsoft does not document which clock it uses."
      ],
      base
    );
  }
};
var appInit = {
  id: "software.appinit",
  group: "SOFTWARE",
  section: "Persistence",
  label: "AppInit_DLLs",
  description: "DLLs loaded into every GUI program, and whether loading them is switched on.",
  run(ctx) {
    const rows = [];
    let found = false;
    for (const [prefix, view] of VIEWS) {
      const k = ctx.hive.get(`${prefix}${NT2}\\Windows`);
      if (!k) continue;
      found = true;
      for (const [n, label] of [["AppInit_DLLs", "DLLs"], ["LoadAppInit_DLLs", "Loading switched on"], ["RequireSignedAppInit_DLLs", "Signed DLLs only"]]) {
        const v = k.value(n);
        if (!v) continue;
        const isNum = n !== "AppInit_DLLs";
        const n2 = num(k, n);
        const value = isNum ? n2 === void 0 ? "" : `${n2} (${n2 ? "Yes" : "No"})` : str(k, n);
        const r = row(ctx, k, `${k.offset}:${n}`, { view, setting: `${n} \xB7 ${label}`, value, lastWrite: lastWrite(k) }, n);
        if (n === "AppInit_DLLs" && value.trim()) r.tone = "warn";
        rows.push(r);
      }
    }
    if (!found) return notFound("AppInit_DLLs", `${NT2}\\Windows`);
    return table(
      "AppInit_DLLs",
      [col("view", "View"), col("setting", "Value"), col("value", "Data", true), col("lastWrite", "Key last write (UTC)", true)],
      rows,
      [
        "DLLs in AppInit_DLLs (comma or space separated) are loaded into every program that loads user32.dll. From Windows 7, LoadAppInit_DLLs switches this on (1) or off (0), and RequireSignedAppInit_DLLs allows only signed DLLs (Ch. 3).",
        "An empty AppInit_DLLs is normal."
      ]
    );
  }
};
var winlogonNotify = {
  id: "software.winlogonnotify",
  group: "SOFTWARE",
  section: "Persistence",
  label: "Winlogon Notify packages",
  description: "DLLs that Winlogon notifies at logon, logoff, lock, unlock and screensaver start.",
  run(ctx) {
    const path = `${NT2}\\Winlogon\\Notify`;
    const rows = [];
    let found = false;
    for (const [prefix, view] of VIEWS) {
      const k = ctx.hive.get(`${prefix}${path}`);
      if (!k) continue;
      found = true;
      for (const p of k.subkeys()) {
        const events = p.values().filter((v) => !/^(DllName|Asynchronous|Impersonate|SafeMode)$/i.test(v.name)).map((v) => `${v.name}=${str(p, v.name)}`);
        rows.push(row(ctx, p, `${p.offset}`, { view, name: p.name, dll: str(p, "DllName"), events: events.join(", "), lastWrite: lastWrite(p) }, "DllName"));
      }
    }
    if (!found) return notFound("Winlogon Notify packages", path);
    return table(
      "Winlogon Notify packages",
      [col("view", "View"), col("name", "Package"), col("dll", "DllName", true), col("events", "Event handlers", true), col("lastWrite", "Key last write (UTC)", true)],
      rows,
      ["Each package DLL is loaded by Winlogon and called on logon, logoff, lock, unlock and screensaver events. Malware such as Virtumonde has used this key (Ch. 3). Windows Vista and later no longer use Notify packages, so entries there are worth a look."],
      path
    );
  }
};
var shellExt = {
  id: "software.shellext",
  group: "SOFTWARE",
  section: "Persistence",
  label: "Approved shell extensions",
  description: "Shell extensions Explorer loads, joined to their DLL. DLLs given without a folder are marked.",
  run(ctx) {
    const rows = [];
    let found = false;
    for (const [prefix, view] of VIEWS) {
      const k = ctx.hive.get(`${prefix}${CV3}\\Shell Extensions\\Approved`);
      if (!k) continue;
      found = true;
      for (const v of k.values()) {
        if (!v.name.startsWith("{")) continue;
        const info = clsidInfo(ctx, prefix, v.name);
        const r = row(ctx, k, `${k.offset}:${v.name}`, {
          view,
          clsid: v.name,
          name: str(k, v.name) || info.name,
          dll: info.dll,
          explicit: info.dll ? hasPath(info.dll) ? "Yes" : "No" : "",
          lastWrite: lastWrite(k)
        }, v.name);
        if (info.dll && !hasPath(info.dll)) r.tone = "warn";
        rows.push(r);
      }
    }
    if (!found) return notFound("Approved shell extensions", `${CV3}\\Shell Extensions\\Approved`);
    rows.sort((a, b) => a.cells.explicit === b.cells.explicit ? 0 : a.cells.explicit === "No" ? -1 : 1);
    return table(
      "Approved shell extensions",
      [
        col("view", "View"),
        col("clsid", "CLSID", true),
        col("name", "Name"),
        col("dll", "DLL (InprocServer32)", true),
        col("explicit", "Folder given"),
        col("lastWrite", "Approved key last write (UTC)", true)
      ],
      rows,
      [
        `Explorer loads these when the shell starts. A DLL given without a folder is found by DLL search order, which starts in C:\\Windows (Explorer's own folder), so a DLL of the same name placed there loads instead (Ch. 3). Several Windows extensions are listed without a folder, so "No" is a place to check, not proof.`,
        "The DLL comes from Classes\\CLSID in this hive. An empty DLL means the CLSID is not registered here."
      ]
    );
  }
};
var bho = {
  id: "software.bho",
  group: "SOFTWARE",
  section: "Persistence",
  label: "Browser Helper Objects",
  description: "Internet Explorer add-ons (BHOs), joined to their DLL.",
  run(ctx) {
    const rows = [];
    let found = false;
    for (const [prefix, view] of VIEWS) {
      const k = ctx.hive.get(`${prefix}${CV3}\\Explorer\\Browser Helper Objects`);
      if (!k) continue;
      found = true;
      for (const b of k.subkeys()) {
        const info = clsidInfo(ctx, prefix, b.name);
        rows.push(row(ctx, b, `${b.offset}`, { view, clsid: b.name, name: str(b, "") || info.name, dll: info.dll, lastWrite: lastWrite(b) }));
      }
    }
    if (!found) return notFound("Browser Helper Objects", `${CV3}\\Explorer\\Browser Helper Objects`);
    return table(
      "Browser Helper Objects",
      [col("view", "View"), col("clsid", "CLSID", true), col("name", "Name"), col("dll", "DLL (InprocServer32)", true), col("lastWrite", "BHO key last write (UTC)", true)],
      rows,
      ["BHOs are loaded by Internet Explorer. Adware and toolbars often install one (Ch. 3)."]
    );
  }
};
var svchost = {
  id: "software.svchost",
  group: "SOFTWARE",
  section: "Persistence",
  label: "Svchost groups",
  description: "Which services each svchost.exe group is allowed to host.",
  run(ctx) {
    const path = `${NT2}\\Svchost`;
    const k = ctx.hive.get(path);
    if (!k) return notFound("Svchost groups", path);
    const rows = [];
    for (const v of k.values()) {
      const services2 = v.type === 7 ? regMultiString(v.data()) : [decodeValue(v.type, v.data()).display];
      rows.push(row(ctx, k, `${k.offset}:${v.name}`, { group: v.name, services: services2.filter(Boolean).join(", "), count: String(services2.filter(Boolean).length), lastWrite: lastWrite(k) }, v.name));
    }
    return table(
      "Svchost groups",
      [col("group", "Group (svchost -k)"), col("services", "Services", true), col("count", "Count"), col("lastWrite", "Key last write (UTC)", true)],
      rows,
      ["A service runs inside svchost.exe only if it is listed in a group here. Compare with the services that have a ServiceDll in the SYSTEM hive (Services and drivers). A name that is not a real service is a lead (Ch. 3)."],
      path
    );
  }
};
var legacy = {
  id: "system.legacy",
  group: "SYSTEM",
  section: "Persistence",
  label: "LEGACY_* service keys",
  description: "Enum\\Root\\LEGACY_* keys, created when a service or driver runs (mainly Windows XP and 2003).",
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const path = `${ccs}\\Enum\\Root`;
    const k = ctx.hive.get(path);
    if (!k) return notFound("LEGACY_* service keys", path);
    const rows = [];
    for (const l of k.subkeys()) {
      if (!/^LEGACY_/i.test(l.name)) continue;
      const z = l.subkey("0000");
      rows.push(row(ctx, l, `${l.offset}`, {
        name: l.name.slice(7),
        service: str(z, "Service"),
        desc: str(z, "DeviceDesc"),
        first: lastWrite(l),
        last: lastWrite(z)
      }));
    }
    rows.sort((a, b) => a.cells.first.localeCompare(b.cells.first));
    return table(
      "LEGACY_* service keys",
      [
        col("name", "Service (from key name)"),
        col("service", "Service value"),
        col("desc", "Description"),
        col("first", "LEGACY_ key last write (UTC)", true),
        col("last", "0000 key last write (UTC)", true)
      ],
      rows,
      [
        rows.length ? "On Windows XP and 2003 the LEGACY_ key's last write was seen close to the first time the service ran, and the 0000 key's close to the last time. The author did not see the same link on Windows 7 (Ch. 3). Treat these as leads to check against event logs and file times." : "No LEGACY_* keys in this control set.",
        `Control set: ${ccs}. Sorted by LEGACY_ key last write, oldest first.`
      ],
      path
    );
  }
};
var routes = {
  id: "system.routes",
  group: "SYSTEM",
  section: "Persistence",
  label: "Persistent routes",
  description: 'Network routes added with "route add -p", which stay after reboot.',
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const rows = [];
    let found = false;
    for (const svc of ["Tcpip", "Tcpip6"]) {
      const k = ctx.hive.get(`${ccs}\\Services\\${svc}\\Parameters\\PersistentRoutes`);
      if (!k) continue;
      found = true;
      for (const v of k.values()) {
        const p = svc === "Tcpip" ? v.name.split(",") : [];
        rows.push(row(ctx, k, `${k.offset}:${v.name}`, {
          proto: svc === "Tcpip" ? "IPv4" : "IPv6",
          entry: v.name,
          dest: p[0] || "",
          mask: p[1] || "",
          gateway: p[2] || "",
          metric: p[3] || "",
          lastWrite: lastWrite(k)
        }, v.name));
      }
    }
    if (!found) return notFound("Persistent routes", `${ccs}\\Services\\Tcpip\\Parameters\\PersistentRoutes`);
    return table(
      "Persistent routes",
      [
        col("proto", "Protocol"),
        col("entry", "Value name (as stored)", true),
        col("dest", "Destination", true),
        col("mask", "Mask", true),
        col("gateway", "Gateway", true),
        col("metric", "Metric"),
        col("lastWrite", "Key last write (UTC)", true)
      ],
      rows,
      [
        "Each value name is destination,mask,gateway,metric for IPv4. Malware such as Backdoor.Rohimafo added routes to block update sites; businesses also add them on purpose.",
        `Control set: ${ccs}. IPv6 names are shown as stored, not split.`
      ]
    );
  }
};
var SVC_FIELDS = [["ImagePath", "Image path"], ["ServiceDll", "Service DLL"], ["Start", "Start"], ["ObjectName", "Account"]];
function svcField(s, f) {
  if (f === "ServiceDll") return str(s.subkey("Parameters"), "ServiceDll") || str(s, "ServiceDll");
  if (f === "Start") {
    const n = num(s, "Start");
    return n === void 0 ? "" : String(n);
  }
  return str(s, f);
}
var servicesDiff = {
  id: "system.servicesdiff",
  group: "SYSTEM",
  section: "Persistence",
  label: "Services: differences between control sets",
  description: "Services added, removed or changed in the current control set compared with the other control sets.",
  run(ctx) {
    const sets = controlSets(ctx.hive);
    const cur = sets[0];
    const curSvc = ctx.hive.get(`${cur}\\Services`);
    if (!curSvc) return notFound("Services: differences between control sets", `${cur}\\Services`);
    const rows = [];
    const curMap = new Map(curSvc.subkeys().map((s) => [s.name.toLowerCase(), s]));
    for (const other of sets.slice(1)) {
      const o = ctx.hive.get(`${other}\\Services`);
      if (!o) continue;
      const oMap = new Map(o.subkeys().map((s) => [s.name.toLowerCase(), s]));
      for (const [n, s] of curMap) {
        const os = oMap.get(n);
        if (!os) {
          const r = row(ctx, s, `${s.offset}:${other}`, { service: s.name, change: `Only in ${cur}`, field: "Image path", current: str(s, "ImagePath"), other: "", compared: other, curWrite: lastWrite(s), otherWrite: "" });
          r.tone = "warn";
          rows.push(r);
          continue;
        }
        for (const [f, label] of SVC_FIELDS) {
          const a = svcField(s, f);
          const b = svcField(os, f);
          if (a !== b) {
            const r = row(ctx, s, `${s.offset}:${other}:${f}`, { service: s.name, change: "Changed", field: label, current: a, other: b, compared: other, curWrite: lastWrite(s), otherWrite: lastWrite(os) });
            if (f !== "Start") r.tone = "warn";
            rows.push(r);
          }
        }
      }
      for (const [n, os] of oMap) {
        if (curMap.has(n)) continue;
        rows.push(row(ctx, os, `${os.offset}:${other}`, { service: os.name, change: `Only in ${other}`, field: "Image path", current: "", other: str(os, "ImagePath"), compared: other, curWrite: "", otherWrite: lastWrite(os) }));
      }
    }
    const notes = [
      sets.length < 2 ? `Only one control set (${cur}) in this hive, so there is nothing to compare.` : `Current control set ${cur} compared with ${sets.slice(1).join(", ")}. The other set is usually the "last known good" copy, so a difference shows a change made after that copy was saved.`,
      "Start is shown as the number Windows stores (0 boot, 1 system, 2 automatic, 3 manual, 4 disabled)."
    ];
    return table(
      "Services: differences between control sets",
      [
        col("service", "Service"),
        col("change", "Change"),
        col("field", "Field"),
        col("current", `In ${cur}`, true),
        col("other", "In other set", true),
        col("compared", "Other set"),
        col("curWrite", "Current key last write (UTC)", true),
        col("otherWrite", "Other key last write (UTC)", true)
      ],
      rows,
      notes
    );
  }
};
var userLoad = {
  id: "ntuser.loadrun",
  group: "NTUSER",
  section: "Persistence",
  label: "Windows load and run values",
  description: 'The older "load" and "run" autostart values, and a per-user Winlogon shell.',
  run(ctx) {
    const rows = [];
    const add = (path, names) => {
      const k = ctx.hive.get(path);
      if (!k) return;
      for (const n of names) {
        const v = k.value(n);
        if (!v) continue;
        const value = str(k, n);
        const r = row(ctx, k, `${k.offset}:${n}`, { key: path, name: n, value, lastWrite: lastWrite(k) }, n);
        if (value.trim()) r.tone = "warn";
        rows.push(r);
      }
    };
    add(`Software\\${NT2}\\Windows`, ["load", "run"]);
    add(`Software\\${NT2}\\Winlogon`, ["Shell"]);
    return table(
      "Windows load and run values",
      [col("key", "Key"), col("name", "Value"), col("value", "Data", true), col("lastWrite", "Key last write (UTC)", true)],
      rows,
      [
        rows.length ? 'Programs in "load" and "run" start when this user logs on, like the Run key. They are an older location that malware still uses (Ch. 4). A per-user Winlogon Shell replaces Explorer for this user.' : "No load, run or per-user Shell values in this hive."
      ]
    );
  }
};
var SOFTWARE_PERSISTENCE = [appCompatSdb, appInit, winlogonNotify, shellExt, bho, svchost];
var SYSTEM_PERSISTENCE = [legacy, routes, servicesDiff];
var NTUSER_PERSISTENCE = [userLoad];

// src/plugins/registry/bookmarks/activity.ts
var CV4 = "Software\\Microsoft\\Windows\\CurrentVersion";
function ascii(d) {
  let s = "";
  for (const b of d) {
    if (b === 0) break;
    s += String.fromCharCode(b);
  }
  return s;
}
function pdfDateTz(s) {
  const t = s.trim();
  if (!/^D:\d{4}/.test(t)) return t ? "none" : void 0;
  if (/^D:\d{4,14}Z/.test(t)) return "utc";
  if (/^D:\d{4,14}[+-]\d{1,2}/.test(t)) return "offset";
  return "none";
}
function text(k, name) {
  const v = k?.value(name);
  if (!v) return "";
  if (v.type === 1 || v.type === 2) return str(k, name);
  if (v.type === 3) {
    const d = v.data();
    return d.length >= 4 && d[1] === 0 && d[3] === 0 && d[0] !== 0 ? utf16z(d) : ascii(d);
  }
  return decodeValue(v.type, v.data()).display;
}
var adobe = {
  id: "ntuser.adobe",
  group: "NTUSER",
  section: "Files and folders",
  label: "Adobe Reader recent files",
  description: "PDF files opened in Adobe Reader or Acrobat (cRecentFiles c1 to c100), with page count, size and sDate.",
  run(ctx) {
    const base = "Software\\Adobe";
    const adobeKey = ctx.hive.get(base);
    if (!adobeKey) return notFound("Adobe Reader recent files", base);
    const rows = [];
    for (const product of adobeKey.subkeys()) {
      for (const ver of product.subkeys()) {
        const rf = ver.subkey("AVGeneral")?.subkey("cRecentFiles");
        if (!rf) continue;
        const items = rf.subkeys().filter((c) => /^c\d+$/i.test(c.name));
        items.sort((a, b) => parseInt(a.name.slice(1), 10) - parseInt(b.name.slice(1), 10));
        for (const c of items) {
          const sDate = text(c, "sDate");
          const size = num(c, "uFileSize");
          const pages = num(c, "uPageCount");
          const r = row(ctx, c, `${c.offset}`, {
            app: `${product.name} ${ver.name}`,
            entry: c.name,
            file: text(c, "tDIText") || text(c, "tFileName"),
            fileName: text(c, "tFileName"),
            pages: pages === void 0 ? "" : String(pages),
            size: size === void 0 ? "" : String(size),
            sDate,
            lastWrite: lastWrite(c)
          }, "sDate");
          const tz = pdfDateTz(sDate);
          if (tz) r.cellTz = { sDate: tz };
          rows.push(r);
        }
      }
    }
    if (!rows.length) return notFound("Adobe Reader recent files", `${base}\\<product>\\<version>\\AVGeneral\\cRecentFiles`);
    return table(
      "Adobe Reader recent files",
      [
        col("app", "Product"),
        col("entry", "Entry"),
        col("file", "File (tDIText)", true),
        col("fileName", "File name"),
        col("pages", "Pages"),
        col("size", "Size (bytes)"),
        col("sDate", "sDate (as stored)", true),
        col("lastWrite", "Key last write (UTC)", true)
      ],
      rows,
      [
        "c1 is the most recent file. When a file is opened the others are pushed down one place, so all the c keys usually share one last write time; use sDate for each file instead (Ch. 4, after Jason Hale).",
        "sDate is a PDF date string (D:YYYYMMDDHHmmSS and an optional zone), shown exactly as stored. Its tag comes from its own text: a +/- offset is OFFSET, Z is UTC, nothing is NO TZ."
      ]
    );
  }
};
function mruRows(ctx, k, source, names) {
  return names.filter((n) => k.value(n)).map(
    (n, i) => row(ctx, k, `${k.offset}:${n}`, { source, order: String(i + 1), name: n, entry: text(k, n), lastWrite: i === 0 ? lastWrite(k) : "" }, n)
  );
}
var MRU_COLUMNS = [col("source", "List"), col("order", "Order"), col("name", "Value"), col("entry", "Entry", true), col("lastWrite", "Key last write (UTC, newest entry only)", true)];
var MRU_NOTE = "Order 1 is the newest entry. The key last write is when that entry was added, so it is shown on that row only.";
var applets = {
  id: "ntuser.applets",
  group: "NTUSER",
  section: "Files and folders",
  label: "Paint and WordPad recent files",
  description: "Recent File List of the Paint and WordPad applets.",
  run(ctx) {
    const rows = [];
    for (const app of ["Paint", "Wordpad"]) {
      const k = ctx.hive.get(`${CV4}\\Applets\\${app}\\Recent File List`);
      if (!k) continue;
      const names = k.values().map((v) => v.name).filter((n) => /^File\d+$/i.test(n));
      names.sort((a, b) => parseInt(a.slice(4), 10) - parseInt(b.slice(4), 10));
      rows.push(...mruRows(ctx, k, app, names));
    }
    if (!rows.length) return notFound("Paint and WordPad recent files", `${CV4}\\Applets\\<Paint|Wordpad>\\Recent File List`);
    return table("Paint and WordPad recent files", MRU_COLUMNS, rows, [`${MRU_NOTE} File1 is the newest (Ch. 4).`]);
  }
};
var ACMRU = {
  "5001": "Internet search",
  "5603": "Files or folders search",
  "5604": "Word or phrase in a file",
  "5647": "Computers or people"
};
var acmru = {
  id: "ntuser.acmru",
  group: "NTUSER",
  section: "Searches",
  label: "XP Search Assistant (ACMru)",
  description: "Terms searched for with the Windows XP Search Assistant.",
  run(ctx) {
    const path = "Software\\Microsoft\\Search Assistant\\ACMru";
    const k = ctx.hive.get(path);
    if (!k) return notFound("XP Search Assistant (ACMru)", path);
    const rows = [];
    for (const s of k.subkeys()) {
      const names = s.values().map((v) => v.name).filter((n) => /^\d+$/.test(n)).sort();
      rows.push(...mruRows(ctx, s, `${s.name} ${ACMRU[s.name] ? `(${ACMRU[s.name]})` : ""}`.trim(), names));
    }
    return table("XP Search Assistant (ACMru)", MRU_COLUMNS, rows, [`${MRU_NOTE} Value 000 is the newest (Ch. 4).`], path);
  }
};
var vnc = {
  id: "ntuser.vnc",
  group: "NTUSER",
  section: "Remote access",
  label: "VNC viewer history",
  description: "Hosts this user connected to with the RealVNC or ORL VNC viewer.",
  run(ctx) {
    const rows = [];
    for (const [path, src] of [["Software\\RealVNC\\vncviewer\\MRU", "RealVNC"], ["Software\\ORL\\VNCviewer\\MRU", "ORL VNC"]]) {
      const k = ctx.hive.get(path);
      if (!k) continue;
      for (const v of k.values()) {
        rows.push(row(ctx, k, `${k.offset}:${v.name}`, { source: src, name: v.name, entry: text(k, v.name), lastWrite: lastWrite(k) }, v.name));
      }
    }
    if (!rows.length) return notFound("VNC viewer history", "Software\\RealVNC\\vncviewer\\MRU, Software\\ORL\\VNCviewer\\MRU");
    return table(
      "VNC viewer history",
      [col("source", "Viewer"), col("name", "Value"), col("entry", "Data (as stored)", true), col("lastWrite", "Key last write (UTC)", true)],
      rows,
      ['Each value is shown as stored, including any "Order" value. The key last write is when the list last changed, not when each host was used (Ch. 4).']
    );
  }
};
function officeAddinRows(ctx, prefixes) {
  const rows = [];
  for (const prefix of prefixes) {
    const office = ctx.hive.get(`${prefix}Microsoft\\Office`);
    for (const app of office?.subkeys() || []) {
      const addins = app.subkey("Addins");
      for (const a of addins?.subkeys() || []) {
        const lb = num(a, "LoadBehavior");
        rows.push(row(ctx, a, `${a.offset}`, {
          app: app.name,
          progId: a.name,
          name: str(a, "FriendlyName"),
          description: str(a, "Description"),
          loadBehavior: lb === void 0 ? "" : String(lb),
          manifest: str(a, "Manifest"),
          lastWrite: lastWrite(a)
        }, "LoadBehavior"));
      }
    }
  }
  return rows;
}
var ADDIN_COLUMNS = [
  col("app", "Application"),
  col("progId", "Add-in (ProgID)", true),
  col("name", "Friendly name"),
  col("description", "Description"),
  col("loadBehavior", "LoadBehavior"),
  col("manifest", "Manifest", true),
  col("lastWrite", "Key last write (UTC)", true)
];
var ADDIN_NOTES = [
  "Office loads these add-ins into Word, Excel, Outlook and the other apps. LoadBehavior is shown as stored; 3 means loaded at startup. An add-in is a way to run code each time an Office app starts.",
  "The DLL for a COM add-in is found through its ProgID under Classes; for an add-in with a Manifest, the manifest path is shown."
];
var officeAddinsUser = {
  id: "ntuser.officeaddins",
  group: "NTUSER",
  section: "Persistence",
  label: "Office add-ins",
  description: "Office add-ins registered for this user.",
  run(ctx) {
    const rows = officeAddinRows(ctx, ["Software\\", "Software\\Wow6432Node\\"]);
    if (!rows.length) return notFound("Office add-ins", "Software\\Microsoft\\Office\\<app>\\Addins");
    return table("Office add-ins (user)", ADDIN_COLUMNS, rows, ADDIN_NOTES);
  }
};
var officeAddinsMachine = {
  id: "software.officeaddins",
  group: "SOFTWARE",
  section: "Persistence",
  label: "Office add-ins",
  description: "Office add-ins registered for every user.",
  run(ctx) {
    const rows = officeAddinRows(ctx, ["", "WOW6432Node\\"]);
    if (!rows.length) return notFound("Office add-ins", "Microsoft\\Office\\<app>\\Addins");
    return table("Office add-ins (machine)", ADDIN_COLUMNS, rows, ADDIN_NOTES);
  }
};
function splitAudioEntry(s) {
  const bar = s.indexOf("|");
  if (bar < 0) return { output: "", program: s, input: "" };
  const rest = s.slice(bar + 1);
  const b = rest.lastIndexOf("%b");
  return { output: s.slice(0, bar), program: b >= 0 ? rest.slice(0, b) : rest, input: b >= 0 ? rest.slice(b + 2) : "" };
}
var audio = {
  id: "ntuser.audio",
  group: "NTUSER",
  section: "Execution",
  label: "Programs that used audio",
  description: "Programs Windows registered with an audio device for this user (sound mixer settings).",
  run(ctx) {
    const path = "Software\\Microsoft\\Internet Explorer\\LowRegistry\\Audio\\PolicyConfig\\PropertyStore";
    const k = ctx.hive.get(path);
    if (!k) return notFound("Programs that used audio", path);
    const rows = [];
    for (const s of k.subkeys()) {
      const raw = str(s, "");
      const e = splitAudioEntry(raw);
      rows.push(row(ctx, s, `${s.offset}`, { program: e.program, output: e.output, input: e.input, keyName: s.name, lastWrite: lastWrite(s) }, ""));
    }
    rows.sort((a, b) => a.cells.lastWrite.localeCompare(b.cells.lastWrite));
    return table(
      "Programs that used audio",
      [col("program", "Program", true), col("output", "Output device", true), col("input", "Input device", true), col("keyName", "Key", true), col("lastWrite", "Key last write (UTC)", true)],
      rows,
      [
        "Windows adds a program here when it first asks for the audio drivers, and the entry stays after the program is removed (Brian Baskin 2014, cited in Ch. 3). Paths use device names such as \\Device\\HarddiskVolume2 instead of drive letters, which can show a program run from a mounted or encrypted volume.",
        'The value is split at "|" and "%b" into output device, program and input device, as described by Baskin; the stored text is in the tree. Sorted by key last write, oldest first.'
      ],
      path
    );
  }
};
var landesk = {
  id: "software.landesk",
  group: "SOFTWARE",
  section: "Execution",
  label: "LANDesk program log",
  description: "Programs recorded by LANDesk software monitoring, with user, run count and first/last started.",
  run(ctx) {
    const rows = [];
    let found = false;
    const sub = "LANDesk\\ManagementSuite\\WinClient\\SoftwareMonitoring\\MonitorLog";
    for (const prefix of ["", "WOW6432Node\\"]) {
      const k = ctx.hive.get(`${prefix}${sub}`);
      if (!k) continue;
      found = true;
      for (const p of k.subkeys()) {
        const t = (n) => {
          const v = p.value(n);
          if (!v) return "";
          const d = v.data();
          return d.length >= 8 ? filetimeToString(filetimeFromBytes(d)) : decodeValue(v.type, d).display;
        };
        const runs = num(p, "Total Runs");
        const dur = num(p, "Total Duration");
        rows.push(row(ctx, p, `${p.offset}`, {
          program: p.name,
          user: str(p, "Current User"),
          runs: runs === void 0 ? "" : String(runs),
          duration: dur === void 0 ? "" : String(dur),
          first: t("First Started"),
          last: t("Last Started"),
          lastWrite: lastWrite(p)
        }, "Last Started"));
      }
    }
    if (!found) return notFound("LANDesk program log", sub);
    return table(
      "LANDesk program log",
      [
        col("program", "Program (key name)", true),
        col("user", "Current User"),
        col("runs", "Total Runs"),
        col("duration", "Total Duration (as stored)"),
        col("first", "First Started (FILETIME, time zone not documented)", true),
        col("last", "Last Started (FILETIME, time zone not documented)", true),
        col("lastWrite", "Key last write (UTC)", true)
      ],
      rows,
      [
        'LANDesk records each program run, often for longer than ShimCache keeps it. "Current User" is the account that ran it most recently (Ch. 3).',
        "First Started and Last Started are decoded as FILETIMEs and carry no time zone tag, because LANDesk does not document which clock it uses."
      ],
      sub
    );
  }
};
var networkCards = {
  id: "software.networkcards",
  group: "SOFTWARE",
  section: "Network",
  label: "Network cards",
  description: "Network adapters listed under NetworkCards, with their interface GUID.",
  run(ctx) {
    const path = "Microsoft\\Windows NT\\CurrentVersion\\NetworkCards";
    const k = ctx.hive.get(path);
    if (!k) return notFound("Network cards", path);
    const rows = k.subkeys().map((c) => row(ctx, c, `${c.offset}`, { index: c.name, description: str(c, "Description"), service: str(c, "ServiceName"), lastWrite: lastWrite(c) }, "Description"));
    return table(
      "Network cards",
      [col("index", "Number"), col("description", "Description"), col("service", "ServiceName (interface GUID)", true), col("lastWrite", "Key last write (UTC)", true)],
      rows,
      ["ServiceName is the interface GUID; the same GUID names the adapter's key under Tcpip\\Parameters\\Interfaces in the SYSTEM hive (Network interfaces) (Ch. 3)."],
      path
    );
  }
};
var NTUSER_ACTIVITY = [adobe, applets, acmru, vnc, officeAddinsUser, audio];
var SOFTWARE_ACTIVITY = [landesk, networkCards, officeAddinsMachine];

// src/core/hidden.ts
var HIDDEN = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00A0\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u2000-\u200F\u2028-\u202F\u205F-\u206F\u3000\u3164\uFEFF\uFFA0\uFFF9-\uFFFB]/g;
function hasHidden(s) {
  HIDDEN.lastIndex = 0;
  return HIDDEN.test(s);
}
function hiddenMarker(ch) {
  return `\u27E8U+${ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}\u27E9`;
}
function splitHidden(s) {
  const out2 = [];
  let last = 0;
  HIDDEN.lastIndex = 0;
  for (let m = HIDDEN.exec(s); m; m = HIDDEN.exec(s)) {
    if (m.index > last) out2.push({ text: s.slice(last, m.index), hidden: false });
    out2.push({ text: m[0], hidden: true });
    last = m.index + 1;
  }
  if (last < s.length) out2.push({ text: s.slice(last), hidden: false });
  return out2;
}
function revealText(s) {
  return splitHidden(s).map((p) => p.hidden ? hiddenMarker(p.text) : p.text).join("");
}

// src/plugins/registry/bookmarks/checks.ts
var DUMP = { 0: "None", 1: "Complete memory dump", 2: "Kernel memory dump", 3: "Small memory dump (minidump)", 7: "Automatic memory dump" };
var evidenceSettings = {
  id: "system.evidencesettings",
  group: "SYSTEM",
  section: "Security settings",
  label: "Settings that change evidence",
  description: "Hibernation, crash dumps, file name tunnelling and Windows Firewall: settings that decide which artifacts exist.",
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const c = `${ccs}\\Control`;
    const fw = `${ccs}\\Services\\SharedAccess\\Parameters\\FirewallPolicy`;
    const on = (n) => n === void 0 ? "" : n ? "Yes" : "No";
    const t = settingsTable(ctx, "Settings that change evidence", [
      { key: `${c}\\Power`, value: "HibernateEnabled", label: "Hibernation", meaning: (n) => n === void 0 ? "" : n ? "On (hiberfil.sys may hold memory)" : "Off", warn: (n) => n === 0 },
      { key: `${c}\\Power`, value: "HiberFileSizePercent", label: "Hibernation file size (%)", meaning: () => "" },
      { key: `${c}\\CrashControl`, value: "CrashDumpEnabled", label: "Crash dump type", meaning: (n) => n === void 0 ? "" : DUMP[n] || "", warn: (n) => n === 0 },
      { key: `${c}\\CrashControl`, value: "DumpFile", label: "Crash dump file", meaning: () => "" },
      { key: `${c}\\CrashControl`, value: "MinidumpDir", label: "Minidump folder", meaning: () => "" },
      { key: `${c}\\CrashControl`, value: "Overwrite", label: "Overwrite existing dump", meaning: on },
      { key: `${c}\\FileSystem`, value: "MaximumTunnelEntries", label: "File name tunnelling (max entries)", meaning: (n) => n === 0 ? "Off" : n === void 0 ? "" : "On", warn: (n) => n === 0 },
      { key: `${c}\\FileSystem`, value: "MaximumTunnelEntryAgeInSeconds", label: "File name tunnelling (seconds kept)", meaning: () => "" },
      ...["DomainProfile", "StandardProfile", "PublicProfile"].flatMap((p) => [
        { key: `${fw}\\${p}`, value: "EnableFirewall", label: `Firewall: ${p}`, meaning: (n) => n === void 0 ? "" : n ? "On" : "Off", warn: (n) => n === 0 },
        { key: `${fw}\\${p}`, value: "DisableNotifications", label: `Firewall notifications: ${p}`, meaning: (n) => n === void 0 ? "" : n ? "Off" : "On" }
      ])
    ], [
      `Control set: ${ccs}. Values are shown as stored, with Microsoft's meaning beside them. A setting that is missing uses the Windows default and is not listed.`,
      "File name tunnelling: when a file is deleted or renamed and a new file takes its name within the time kept (15 seconds by default), Windows gives the new file the old file's creation time (Microsoft KB 172190). MaximumTunnelEntries 0 turns this off.",
      "Turning off hibernation, crash dumps or the firewall removes artifacts (hiberfil.sys, memory dumps, firewall logs) or changes what can reach the system (Ch. 1)."
    ]);
    for (const p of ["DomainProfile", "StandardProfile"]) {
      const list = ctx.hive.get(`${fw}\\${p}\\AuthorizedApplications\\List`);
      for (const v of list?.values() || []) {
        t.rows.push(row(ctx, list, `${list.offset}:${v.name}`, { setting: `Firewall exception: ${p}`, value: str(list, v.name), meaning: "Program allowed through the firewall", key: `${fw}\\${p}\\AuthorizedApplications\\List` }, v.name));
      }
    }
    return t;
  }
};
var knownDlls = {
  id: "system.knowndlls",
  group: "SYSTEM",
  section: "Security settings",
  label: "KnownDLLs",
  description: "DLLs that Windows always loads from System32, which protects them from DLL search-order hijacking.",
  run(ctx) {
    const ccs = currentControlSet(ctx.hive);
    const path = `${ccs}\\Control\\Session Manager\\KnownDLLs`;
    const k = ctx.hive.get(path);
    if (!k) return notFound("KnownDLLs", path);
    const rows = k.values().map((v) => row(ctx, k, `${k.offset}:${v.name}`, { name: v.name, dll: v.type === 7 ? regMultiString(v.data()).join(", ") : str(k, v.name) }, v.name));
    return table(
      "KnownDLLs",
      [col("name", "Value"), col("dll", "DLL", true)],
      rows,
      [
        `Control set: ${ccs}. Key last write (UTC) ${lastWrite(k)}.`,
        "A DLL listed here is always loaded from System32, so a copy of the same name placed in a program's folder is not loaded. A shell extension DLL that is not listed here and has no folder can be hijacked (Ch. 3, see Approved shell extensions)."
      ],
      path
    );
  }
};
var recycleSettings = {
  id: "ntuser.recyclesettings",
  group: "NTUSER",
  section: "Security settings",
  label: "Recycle Bin bypass",
  description: "NukeOnDelete and NoRecycleFiles: settings that delete files at once instead of moving them to the Recycle Bin.",
  run(ctx) {
    const rows = [];
    const bb = ctx.hive.get("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\BitBucket");
    const add = (k, name, where) => {
      const n = num(k, name);
      if (n === void 0) return;
      const r = row(ctx, k, `${k.offset}:${name}`, { where, setting: name, value: String(n), meaning: n ? "Files are deleted at once (no Recycle Bin)" : "Recycle Bin used", lastWrite: lastWrite(k) }, name);
      if (n) r.tone = "warn";
      rows.push(r);
    };
    if (bb) {
      add(bb, "NukeOnDelete", "BitBucket");
      for (const vol of bb.subkey("Volume")?.subkeys() || []) add(vol, "NukeOnDelete", `BitBucket\\Volume\\${vol.name}`);
    }
    const pol = ctx.hive.get("Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer");
    if (pol) add(pol, "NoRecycleFiles", "Policies\\Explorer");
    return table(
      "Recycle Bin bypass",
      [col("where", "Key", true), col("setting", "Setting"), col("value", "Value"), col("meaning", "Meaning"), col("lastWrite", "Key last write (UTC)", true)],
      rows,
      [rows.length ? "When NukeOnDelete or NoRecycleFiles is 1, deleted files skip the Recycle Bin, so there are no $I/$R files for them. Volume keys are named by volume GUID." : "No NukeOnDelete or NoRecycleFiles values in this hive, so the Recycle Bin is used as normal."]
    );
  }
};
var LARGE_BINARY = 4096;
var SCRIPT = /powershell|pwsh|mshta|javascript:|vbscript:|wscript|cscript|frombase64string|-enc(odedcommand)?\s|iex\s*\(|invoke-expression|downloadstring|regsvr32[^\n]*\/i:http/i;
function walk(root, visit) {
  const stack = [root];
  const seen = /* @__PURE__ */ new Set();
  while (stack.length) {
    const k = stack.pop();
    if (seen.has(k.offset)) continue;
    seen.add(k.offset);
    visit(k);
    stack.push(...k.subkeys());
  }
}
function hiveChecks(ctx) {
  const rows = [];
  walk(ctx.hive.root(), (k) => {
    if (!k.isRoot && hasHidden(k.name)) {
      const r = row(ctx, k, `${k.offset}:name`, { check: "Hidden characters in key name", key: k.path, value: "", size: "", detail: revealText(k.name), lastWrite: lastWrite(k) });
      r.tone = "warn";
      rows.push(r);
    }
    for (const v of k.values()) {
      const add = (check, detail, warn = true) => {
        const r = row(ctx, k, `${k.offset}:${v.name}:${check}`, { check, key: k.path, value: revealText(v.name || "(default)"), size: String(v.size), detail, lastWrite: lastWrite(k) }, v.name);
        if (warn) r.tone = "warn";
        rows.push(r);
      };
      if (hasHidden(v.name)) add("Hidden characters in value name", revealText(v.name));
      if (v.size === 0 || v.size > 16 * 1024 * 1024) continue;
      const d = v.data();
      if (d.length >= 2 && d[0] === 77 && d[1] === 90) add("Data starts with MZ (program)", decodeValue(3, d.subarray(0, 16)).display);
      const isText = v.type === 1 || v.type === 2 || v.type === 7;
      if (isText && v.size < 1024 * 1024) {
        const s = decodeValue(v.type, d).full;
        if (/TVqQAAMAAAAEAAAA|TVpQAAIAAAAEAA/.test(s)) add("Text holds a Base64 program (TVqQ...)", s.slice(0, 160));
        if (SCRIPT.test(s)) add("Script or command text", s.length > 200 ? `${s.slice(0, 200)}\u2026` : s, false);
      }
      if ((v.type === 3 || v.type === 0) && v.size >= LARGE_BINARY) add(`Binary value of ${LARGE_BINARY} bytes or more`, `${v.size} bytes`, false);
    }
  });
  const order = (r) => r.tone === "warn" ? 0 : 1;
  rows.sort((a, b) => order(a) - order(b) || Number(b.cells.size || 0) - Number(a.cells.size || 0));
  return rows;
}
function checksBookmark(group) {
  return {
    id: `${group.toLowerCase()}.checks`,
    group,
    section: "Hive checks",
    label: "Hive-wide checks",
    description: "Every key and value in this hive: hidden-character names, data that is a program, script text and large binary values.",
    run(ctx) {
      const rows = hiveChecks(ctx);
      return table(
        "Hive-wide checks",
        [col("check", "Check"), col("key", "Key", true), col("value", "Value"), col("size", "Size (bytes)"), col("detail", "Detail", true), col("lastWrite", "Key last write (UTC)", true)],
        rows,
        [
          "Malware has kept programs, scripts and configuration in registry values, and hidden key and value names with invisible or right-to-left characters (Ch. 1 and 3). These are leads to check, not findings: Windows and installed programs store large binary values and command lines too.",
          `Highlighted rows: hidden characters, data starting with "MZ" (a Windows program), or Base64 text that starts like a program. Not highlighted: script or command words (powershell, mshta, javascript: and similar) and binary values of ${LARGE_BINARY} bytes or more. Use the column filters to narrow the list.`,
          "Deleted keys and values are not included; see Deleted entries."
        ]
      );
    }
  };
}
var SYSTEM_CHECKS = [evidenceSettings, knownDlls, checksBookmark("SYSTEM")];
var SOFTWARE_CHECKS = [checksBookmark("SOFTWARE")];
var NTUSER_CHECKS = [recycleSettings, checksBookmark("NTUSER")];
var SAM_CHECKS = [checksBookmark("SAM")];

// src/plugins/registry/index.ts
var LOG_RE = /^(.*)\.(log|log1|log2)$/i;
var SAV_RE = /^(.*)\.sav$/i;
var VIEW_LABELS = {
  applied: "Current, logs applied",
  raw: "Current, raw file",
  sav: "Setup backup (.SAV)"
};
var BOOKMARKS_BY_KIND = {
  NTUSER: [...NTUSER_BOOKMARKS, ...NTUSER_BOOKMARKS_2, ...NTUSER_PERSISTENCE, ...NTUSER_ACTIVITY, ...NTUSER_CHECKS],
  SYSTEM: [...SYSTEM_BOOKMARKS, ...SYSTEM_BOOKMARKS_2, ...SYSTEM_PERSISTENCE, ...SYSTEM_CHECKS],
  SOFTWARE: [...SOFTWARE_BOOKMARKS, ...SOFTWARE_BOOKMARKS_2, ...SOFTWARE_PERSISTENCE, ...SOFTWARE_ACTIVITY, ...SOFTWARE_CHECKS],
  SAM: [...SAM_BOOKMARKS, ...SAM_CHECKS]
};
function dirOf(path) {
  const i = Math.max(path.lastIndexOf("/"), path.lastIndexOf("\\"));
  return i >= 0 ? path.slice(0, i).toLowerCase() : "";
}
var VALUE_COLUMNS = [
  { key: "name", label: "Name" },
  { key: "type", label: "Type" },
  { key: "data", label: "Data", mono: true },
  { key: "size", label: "Size" }
];
function valueRow(v) {
  const data = v.data();
  const dec = decodeValue(v.type, data);
  const details = [
    ["Name", v.name || "(default)"],
    ["Type", `${typeName(v.type)} (${v.type >>> 0})`],
    ["Decoded", dec.full],
    ["Size", `${v.size} bytes${v.inline ? " (stored inside the value record)" : ""}`],
    ["Value cell offset", hex32(v.offset)]
  ];
  if (!v.inline) details.push(["Data cell offset", hex32(v.dataOffset)]);
  if (v.dataNote) details.push(["Note", v.dataNote]);
  if (v.deleted) details.push(["State", "Recovered from unallocated space"]);
  const slack = v.slack();
  if (slack.length) details.push(["Slack", `${slack.length} bytes after the data in its cell (not part of the value; shown in the hex pane)`]);
  return {
    key: v.name,
    cells: { name: v.name || "(default)", type: typeName(v.type), data: dec.display, size: String(v.size) },
    bytes: data,
    slack: slack.length ? slack : void 0,
    details,
    tone: v.deleted ? "deleted" : v.dataNote ? "warn" : void 0
  };
}
function keyTable(k, title) {
  const notes = [];
  if (k.deleted) notes.push("This key was recovered from unallocated space. Its values may be partly overwritten.");
  const cls = k.className;
  const sub = [
    k.path ? k.path : `(root) \xB7 stored root key name "${k.name}"`,
    `last write ${filetimeToString(k.lastWritten) || "(none)"} UTC`,
    `${k.subkeyCount} subkeys`,
    `${k.valueCount} values`,
    cls ? `class "${cls}"` : "",
    `cell ${hex32(k.offset)}`
  ].filter(Boolean);
  return { title: title || k.name, subtitle: sub.join(" \xB7 "), columns: VALUE_COLUMNS, rows: k.values().map(valueRow), notes };
}
var RegistryArtifact = class {
  pluginId = "registry";
  id;
  title;
  subtitle;
  sources;
  kind;
  recovery;
  viewsById = /* @__PURE__ */ new Map();
  activeView;
  views;
  nodeCache = /* @__PURE__ */ new Map();
  /** true when only a .SAV backup was loaded, with no current hive. */
  savOnly;
  constructor(id, file, sources, kind, hives2, recovery) {
    this.id = id;
    this.savOnly = !hives2.raw;
    this.title = this.savOnly ? `${file.name} (setup backup)` : file.name;
    this.subtitle = file.path;
    this.sources = sources;
    this.kind = kind;
    this.recovery = recovery;
    for (const vid of ["applied", "raw", "sav"]) {
      const hv = hives2[vid];
      if (hv) this.viewsById.set(vid, { id: vid, label: VIEW_LABELS[vid], hive: hv });
    }
    const ids = [...this.viewsById.keys()];
    if (ids.length > 1) this.views = ids.map((v) => ({ id: v, label: VIEW_LABELS[v] }));
    this.activeView = ids[0];
  }
  /** Base block of the current hive (or of the .SAV when that is all we have). */
  get mainBase() {
    return (this.viewsById.get("raw") || this.viewsById.get("sav")).hive.base;
  }
  /** Name shown for the root key, e.g. "SOFTWARE" (Windows stores e.g. "CMI-CreateHive{GUID}"). */
  get hiveLabel() {
    return this.subtitleName.replace(SAV_RE, "$1");
  }
  get subtitleName() {
    const parts = this.subtitle.split(/[\\/]/);
    return parts[parts.length - 1];
  }
  get category() {
    return ["SAM", "SOFTWARE", "SYSTEM", "NTUSER"].includes(this.kind) ? this.kind : "Other";
  }
  get view() {
    return this.viewsById.get(this.activeView);
  }
  get hive() {
    return this.view.hive;
  }
  setView(id) {
    if (this.viewsById.has(id)) {
      this.activeView = id;
      this.nodeCache.clear();
    }
  }
  deletedScan() {
    const v = this.view;
    if (!v.deleted) v.deleted = scanDeleted(v.hive);
    return v.deleted;
  }
  keyNodeId(k) {
    return `${this.activeView}:${k.deleted ? "d" : "k"}:${k.offset}`;
  }
  keyNode(k) {
    const id = this.keyNodeId(k);
    const cached = this.nodeCache.get(id);
    if (cached) return cached;
    const node = {
      id,
      label: k.isRoot ? `${this.hiveLabel} (root)` : k.name,
      hint: filetimeToString(k.lastWritten),
      tone: k.deleted ? "deleted" : void 0,
      hasChildren: !k.deleted && k.subkeyCount > 0,
      children: () => k.deleted ? [] : k.subkeys().map((s) => this.keyNode(s)),
      table: () => keyTable(k, k.isRoot ? `${this.hiveLabel} (root)` : k.deleted ? k.path : void 0)
    };
    this.nodeCache.set(id, node);
    return node;
  }
  deletedRoot() {
    const id = `${this.activeView}:deleted`;
    const cached = this.nodeCache.get(id);
    if (cached) return cached;
    const node = {
      id,
      label: "Deleted / unallocated",
      tone: "warn",
      hasChildren: true,
      children: () => {
        const scan = this.deletedScan();
        const kids = scan.keys.map((k) => {
          const n = this.keyNode(k);
          return { ...n, label: k.path || k.name };
        });
        kids.forEach((n) => this.nodeCache.set(n.id, n));
        return kids;
      },
      table: () => {
        const scan = this.deletedScan();
        return {
          title: "Deleted / unallocated",
          subtitle: `${scan.keys.length} deleted keys \xB7 ${scan.orphanValues.length} deleted values with no recovered key`,
          columns: VALUE_COLUMNS,
          rows: scan.orphanValues.map((v) => ({ ...valueRow(v), key: `${v.offset}` })),
          notes: [
            "Deleted keys are listed in the tree under this node.",
            "The table shows deleted values whose key could not be recovered.",
            "Recovered data may be partly overwritten. Treat it as a lead and confirm it elsewhere."
          ]
        };
      }
    };
    this.nodeCache.set(id, node);
    return node;
  }
  roots() {
    return [this.keyNode(this.hive.root()), this.deletedRoot()];
  }
  findNode(nodeId) {
    const cached = this.nodeCache.get(nodeId);
    if (cached) return cached;
    const [view, type, off] = nodeId.split(":");
    if (view !== this.activeView) return void 0;
    if (type === "deleted") return this.deletedRoot();
    const k = this.hive.keyAt(Number(off), type === "d");
    return k ? type === "d" ? { ...this.keyNode(k), label: k.path || k.name } : this.keyNode(k) : void 0;
  }
  pathTo(nodeId) {
    const [, type, off] = nodeId.split(":");
    if (type === "d") return [this.deletedRoot().id, nodeId];
    if (type !== "k") return [nodeId];
    const out2 = [];
    let k = this.hive.keyAt(Number(off));
    const seen = /* @__PURE__ */ new Set();
    while (k && !seen.has(k.offset)) {
      seen.add(k.offset);
      out2.push(this.keyNodeId(k));
      if (k.isRoot) break;
      k = k.parent();
    }
    return out2.reverse();
  }
  bookmarks() {
    const defs = BOOKMARKS_BY_KIND[this.kind] || [];
    return defs.map((d) => ({
      id: d.id,
      group: d.group,
      section: d.section,
      label: d.label,
      description: d.description,
      run: () => d.run({ hive: this.hive, artifactId: this.id, nodeId: (k) => this.keyNodeId(k) })
    }));
  }
  search(query, limit, scope = "all") {
    const q = query.toLowerCase();
    const keys = scope === "all" || scope === "keys";
    const names = scope === "all" || scope === "names";
    const data = scope === "all" || scope === "data";
    const hits = [];
    const stack = [this.hive.root()];
    const seen = /* @__PURE__ */ new Set();
    while (stack.length && hits.length < limit) {
      const k = stack.pop();
      if (seen.has(k.offset)) continue;
      seen.add(k.offset);
      const nodeId = this.keyNodeId(k);
      if (keys && k.name.toLowerCase().includes(q)) hits.push({ goto: { artifactId: this.id, nodeId }, where: k.path || "(root)", match: "Key name" });
      for (const v of names || data ? k.values() : []) {
        if (hits.length >= limit) break;
        if (names && v.name.toLowerCase().includes(q)) {
          hits.push({ goto: { artifactId: this.id, nodeId, rowKey: v.name }, where: `${k.path}\\${v.name || "(default)"}`, match: "Value name" });
          continue;
        }
        if (data && v.size > 0 && v.size < 65536 && (v.type === 1 || v.type === 2 || v.type === 7)) {
          const d = decodeValue(v.type, v.data()).full;
          if (d.toLowerCase().includes(q)) {
            hits.push({ goto: { artifactId: this.id, nodeId, rowKey: v.name }, where: `${k.path}\\${v.name || "(default)"}`, match: d.length > 120 ? d.slice(0, 120) + "\u2026" : d });
          }
        }
      }
      const subs = k.subkeys();
      for (let i = subs.length - 1; i >= 0; i--) stack.push(subs[i]);
    }
    return hits;
  }
  status() {
    const raw = this.mainBase;
    const items = [{ label: `${this.kind === "OTHER" ? "Registry hive" : this.kind} \xB7 regf v${raw.major}.${raw.minor}` }];
    if (this.activeView === "sav") {
      const sb = this.viewsById.get("sav").hive.base;
      items.push({
        label: `Showing setup backup (.SAV), last written ${filetimeToString(sb.lastWritten).slice(0, 19)} UTC: an older copy, not the current state`,
        tone: "warn"
      });
    } else if (raw.dirty) {
      if (this.recovery?.applied) {
        items.push({
          label: this.activeView === "applied" ? `Dirty hive: logs applied in memory (${this.recovery.logsUsed.join(", ")})` : "Dirty hive: showing raw file without logs",
          tone: this.activeView === "applied" ? "ok" : "warn"
        });
      } else if (this.recovery) {
        items.push({ label: `Dirty hive: ${this.recovery.messages[this.recovery.messages.length - 1] || "logs could not be applied"}`, tone: "warn" });
      } else {
        items.push({ label: "Dirty hive: no transaction logs supplied", tone: "warn" });
      }
    } else {
      items.push({ label: "Hive is clean", tone: "ok" });
    }
    if (this.hive.warnings.length) items.push({ label: `${this.hive.warnings.length} parser warnings`, tone: "warn" });
    return items;
  }
  /** Extra facts for the hive summary. */
  info() {
    const b = this.mainBase;
    const out2 = [
      ["Hive type", this.kind + (this.savOnly ? " (setup backup only)" : "")],
      ["Embedded file name", b.fileName],
      ["Last written (UTC)", filetimeToString(b.lastWritten)],
      ["Sequence numbers", `${b.primarySeq} / ${b.secondarySeq}${b.dirty ? " (dirty)" : ""}`],
      ["Format version", `${b.major}.${b.minor}`],
      ["Hive bins size", `${b.hbinsSize} bytes`],
      ["Base block checksum", b.checksumOk ? "valid" : `INVALID (stored ${hex32(b.checksumStored)}, computed ${hex32(b.checksumCalc)})`]
    ];
    const sav = this.viewsById.get("sav");
    if (sav && !this.savOnly) {
      out2.push(["Setup backup (.SAV)", `Last written ${filetimeToString(sav.hive.base.lastWritten)} UTC. A copy Windows made during setup or an upgrade; shown separately, never merged.`]);
    }
    if (this.recovery) for (const m of this.recovery.messages) out2.push(["Transaction logs", m]);
    if (this.recovery) for (const r of this.recovery.reports) out2.push([r.name, `${r.format} format \xB7 ${r.note}`]);
    return out2;
  }
};
var registryPlugin = {
  id: "registry",
  name: "Windows Registry",
  description: "Registry hives (SAM, SYSTEM, SOFTWARE, NTUSER.DAT and others) with transaction logs.",
  route: "registry",
  card: {
    title: "Registry",
    summary: "Browse SAM, SYSTEM, SOFTWARE and NTUSER hives with transaction logs applied in memory, deleted entries and quick-check bookmarks.",
    icon: ["M4 4h6v6H4z", "M14 4h6v6h-6z", "M4 14h6v6H4z", "M17 14v6", "M14 17h6"],
    tone: "blue",
    accepts: ["SAM", "SYSTEM", "SOFTWARE", "NTUSER.DAT", ".LOG1 / .LOG2"]
  },
  async claim(files2) {
    const hives2 = [];
    const logs = [];
    for (const f of files2) {
      if (f.size < 512) continue;
      const head = await f.peek(512);
      if (String.fromCharCode(head[0], head[1], head[2], head[3]) !== "regf") continue;
      if (LOG_RE.test(f.name)) logs.push(f);
      else {
        const fileType = new DataView(head.buffer, head.byteOffset, 512).getUint32(28, true);
        if (fileType === 0) hives2.push(f);
        else logs.push(f);
      }
    }
    const groupKey = (f, base) => `${dirOf(f.path)}|${base.toLowerCase()}`;
    const groups2 = /* @__PURE__ */ new Map();
    for (const h of hives2) {
      const sav = SAV_RE.exec(h.name);
      const key = groupKey(h, sav ? sav[1] : h.name);
      const g = groups2.get(key) || {};
      if (sav) g.sav = h;
      else g.main = h;
      groups2.set(key, g);
    }
    const claims = [];
    for (const g of groups2.values()) {
      const primary = g.main || g.sav;
      const related = logs.filter((l) => {
        const m = LOG_RE.exec(l.name);
        return !!m && m[1].toLowerCase() === primary.name.toLowerCase() && dirOf(l.path) === dirOf(primary.path);
      });
      if (g.main && g.sav) related.push(g.sav);
      claims.push({ pluginId: "registry", primary, related, kind: "Registry hive" });
    }
    return claims;
  },
  async open(claim, ctx) {
    const bytes = await claim.primary.read();
    const primaryIsSav = SAV_RE.test(claim.primary.name);
    const sources = [
      { file: claim.primary, role: primaryIsSav ? "Setup backup (.SAV)" : "Hive", sha256AtLoad: await ctx.hash(bytes) }
    ];
    const first = new Hive(bytes);
    let sav = primaryIsSav ? first : void 0;
    const raw = primaryIsSav ? void 0 : first;
    const logInputs = [];
    for (const l of claim.related) {
      const lb = await l.read();
      if (SAV_RE.test(l.name)) {
        sources.push({ file: l, role: "Setup backup (.SAV)", sha256AtLoad: await ctx.hash(lb) });
        sav = new Hive(lb);
        continue;
      }
      sources.push({ file: l, role: "Transaction log", sha256AtLoad: await ctx.hash(lb) });
      logInputs.push({ name: l.name, bytes: lb });
    }
    let recovery;
    let applied;
    if (logInputs.length) {
      recovery = applyTransactionLogs(bytes, logInputs);
      if (recovery.applied && recovery.bytes) applied = new Hive(recovery.bytes);
    }
    const kind = detectHiveKind(claim.primary.name.replace(SAV_RE, "$1"), first);
    return new RegistryArtifact(ctx.newId("hive"), claim.primary, sources, kind, { applied, raw, sav }, recovery);
  }
};

// src/core/hash.ts
async function sha256Hex(data) {
  const subtle = globalThis.crypto?.subtle;
  if (subtle) {
    try {
      const digest = await subtle.digest("SHA-256", data);
      return toHex(new Uint8Array(digest));
    } catch {
    }
  }
  return toHex(sha256(data));
}
function toHex(b) {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}
var K = new Uint32Array([
  1116352408,
  1899447441,
  3049323471,
  3921009573,
  961987163,
  1508970993,
  2453635748,
  2870763221,
  3624381080,
  310598401,
  607225278,
  1426881987,
  1925078388,
  2162078206,
  2614888103,
  3248222580,
  3835390401,
  4022224774,
  264347078,
  604807628,
  770255983,
  1249150122,
  1555081692,
  1996064986,
  2554220882,
  2821834349,
  2952996808,
  3210313671,
  3336571891,
  3584528711,
  113926993,
  338241895,
  666307205,
  773529912,
  1294757372,
  1396182291,
  1695183700,
  1986661051,
  2177026350,
  2456956037,
  2730485921,
  2820302411,
  3259730800,
  3345764771,
  3516065817,
  3600352804,
  4094571909,
  275423344,
  430227734,
  506948616,
  659060556,
  883997877,
  958139571,
  1322822218,
  1537002063,
  1747873779,
  1955562222,
  2024104815,
  2227730452,
  2361852424,
  2428436474,
  2756734187,
  3204031479,
  3329325298
]);
var Sha256 = class {
  h = new Uint32Array([1779033703, 3144134277, 1013904242, 2773480762, 1359893119, 2600822924, 528734635, 1541459225]);
  w = new Uint32Array(64);
  buf = new Uint8Array(64);
  bufLen = 0;
  total = 0;
  update(data) {
    let i = 0;
    this.total += data.length;
    if (this.bufLen) {
      const take = Math.min(64 - this.bufLen, data.length);
      this.buf.set(data.subarray(0, take), this.bufLen);
      this.bufLen += take;
      i = take;
      if (this.bufLen < 64) return this;
      this.block(this.buf, 0);
      this.bufLen = 0;
    }
    const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
    for (; i + 64 <= data.length; i += 64) this.blockView(view, i);
    if (i < data.length) {
      this.buf.set(data.subarray(i), 0);
      this.bufLen = data.length - i;
    }
    return this;
  }
  digest() {
    const tail = new Uint8Array(this.bufLen >= 56 ? 128 : 64);
    tail.set(this.buf.subarray(0, this.bufLen));
    tail[this.bufLen] = 128;
    const bits = BigInt(this.total) * 8n;
    const tv = new DataView(tail.buffer);
    tv.setUint32(tail.length - 8, Number(bits >> 32n), false);
    tv.setUint32(tail.length - 4, Number(bits & 0xffffffffn), false);
    this.block(tail, 0);
    if (tail.length === 128) this.block(tail, 64);
    const out2 = new Uint8Array(32);
    const ov = new DataView(out2.buffer);
    for (let k = 0; k < 8; k++) ov.setUint32(k * 4, this.h[k], false);
    return out2;
  }
  hex() {
    return toHex(this.digest());
  }
  block(src, off) {
    this.blockView(new DataView(src.buffer, src.byteOffset, src.byteLength), off);
  }
  blockView(v, off) {
    const w = this.w;
    const h = this.h;
    for (let i = 0; i < 16; i++) w[i] = v.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const a2 = w[i - 15], b2 = w[i - 2];
      const s0 = (a2 >>> 7 | a2 << 25) ^ (a2 >>> 18 | a2 << 14) ^ a2 >>> 3;
      const s1 = (b2 >>> 17 | b2 << 15) ^ (b2 >>> 19 | b2 << 13) ^ b2 >>> 10;
      w[i] = w[i - 16] + s0 + w[i - 7] + s1 | 0;
    }
    let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (let i = 0; i < 64; i++) {
      const S1 = (e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7);
      const ch = e & f ^ ~e & g;
      const t1 = hh + S1 + ch + K[i] + w[i] | 0;
      const S0 = (a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10);
      const maj = a & b ^ a & c ^ b & c;
      const t2 = S0 + maj | 0;
      hh = g;
      g = f;
      f = e;
      e = d + t1 | 0;
      d = c;
      c = b;
      b = a;
      a = t1 + t2 | 0;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
  }
};
var SLICE = 16 * 1024 * 1024;
async function sha256File(file, onProgress) {
  const s = new Sha256();
  for (let o = 0; o < file.size; o += SLICE) {
    s.update(await file.readRange(o, Math.min(SLICE, file.size - o)));
    await onProgress?.(Math.min(1, (o + SLICE) / Math.max(1, file.size)));
  }
  return s.hex();
}
function sha256(data) {
  const h = new Uint32Array([
    1779033703,
    3144134277,
    1013904242,
    2773480762,
    1359893119,
    2600822924,
    528734635,
    1541459225
  ]);
  const w = new Uint32Array(64);
  const len = data.length;
  const fullBlocks = Math.floor(len / 64);
  const block = new Uint8Array(64);
  const bv = new DataView(block.buffer);
  const compress = (src, off) => {
    const v = new DataView(src.buffer, src.byteOffset + off, 64);
    for (let i = 0; i < 16; i++) w[i] = v.getUint32(i * 4, false);
    for (let i = 16; i < 64; i++) {
      const a2 = w[i - 15], b2 = w[i - 2];
      const s0 = (a2 >>> 7 | a2 << 25) ^ (a2 >>> 18 | a2 << 14) ^ a2 >>> 3;
      const s1 = (b2 >>> 17 | b2 << 15) ^ (b2 >>> 19 | b2 << 13) ^ b2 >>> 10;
      w[i] = w[i - 16] + s0 + w[i - 7] + s1 | 0;
    }
    let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (let i = 0; i < 64; i++) {
      const S1 = (e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7);
      const ch = e & f ^ ~e & g;
      const t1 = hh + S1 + ch + K[i] + w[i] | 0;
      const S0 = (a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10);
      const maj = a & b ^ a & c ^ b & c;
      const t2 = S0 + maj | 0;
      hh = g;
      g = f;
      f = e;
      e = d + t1 | 0;
      d = c;
      c = b;
      b = a;
      a = t1 + t2 | 0;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
  };
  for (let i = 0; i < fullBlocks; i++) compress(data, i * 64);
  const rem = len - fullBlocks * 64;
  block.fill(0);
  block.set(data.subarray(fullBlocks * 64));
  block[rem] = 128;
  if (rem >= 56) {
    compress(block, 0);
    block.fill(0);
  }
  const bitLen = BigInt(len) * 8n;
  bv.setUint32(56, Number(bitLen >> 32n), false);
  bv.setUint32(60, Number(bitLen & 0xffffffffn), false);
  compress(block, 0);
  const out2 = new Uint8Array(32);
  const ov = new DataView(out2.buffer);
  for (let i = 0; i < 8; i++) ov.setUint32(i * 4, h[i], false);
  return out2;
}

// src/core/loader.ts
function fromBytes(name, bytes, path = name) {
  return {
    name,
    path,
    size: bytes.length,
    async peek(n) {
      return bytes.slice(0, n);
    },
    async read() {
      return bytes.slice();
    },
    async readRange(offset, length) {
      return bytes.slice(offset, offset + length);
    }
  };
}
var idCounter = 0;
var context = {
  hash: sha256Hex,
  hashFile: (f, p) => sha256File(f, p),
  newId(prefix) {
    idCounter += 1;
    return `${prefix}-${idCounter}`;
  }
};
async function loadEvidence(plugins, files2, onProgress) {
  let remaining = files2.slice();
  const claims = [];
  for (const p of plugins) {
    const got = await p.claim(remaining);
    const used = /* @__PURE__ */ new Set();
    for (const c of got) {
      used.add(c.primary);
      c.related.forEach((r) => used.add(r));
    }
    claims.push(...got);
    remaining = remaining.filter((f) => !used.has(f));
  }
  const opened = [];
  const errors = [];
  for (const c of claims) {
    const plugin = plugins.find((p) => p.id === c.pluginId);
    onProgress?.(`Parsing ${c.primary.path}\u2026`);
    try {
      const ctx = { ...context, progress: onProgress ? async (m, f) => {
        onProgress(m, f);
        await nextFrame();
      } : void 0 };
      const art = await plugin.open(c, ctx);
      onProgress?.(`Verifying SHA-256 of ${c.primary.path}\u2026`, 0.97);
      await nextFrame();
      await verifySources(art, onProgress ? async (name, f) => {
        onProgress(`Verifying SHA-256 of ${name}\u2026`, 0.97 + 0.03 * f);
        await nextFrame();
      } : void 0);
      opened.push(art);
    } catch (e) {
      errors.push({ file: c.primary, message: e instanceof Error ? e.message : String(e) });
    }
  }
  return { opened, skipped: remaining, errors };
}
var BIG_FILE = 64 * 1024 * 1024;
async function verifySources(art, progress) {
  for (const s of art.sources) {
    s.sha256AtCheck = s.file.size > BIG_FILE ? await sha256File(s.file, (f) => progress?.(s.file.name, f)) : await sha256Hex(await s.file.read());
    s.unchanged = s.sha256AtCheck === s.sha256AtLoad;
  }
}
function nextFrame() {
  return new Promise((r) => setTimeout(r, 0));
}

// tools/csv.ts
function csvCell(v) {
  return /[",\r\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
}
function tableToCsv(t) {
  const lines = [t.columns.map((c) => csvCell(c.label)).join(",")];
  for (const r of t.rows) lines.push(t.columns.map((c) => csvCell(r.cells[c.key] ?? "")).join(","));
  return "\uFEFF" + lines.join("\r\n") + "\r\n";
}

// tools/run-bookmarks.ts
function arg(name) {
  const i = process.argv.indexOf(`--${name}`);
  if (i < 0 || !process.argv[i + 1]) {
    console.error(`Missing --${name}`);
    process.exit(2);
  }
  return process.argv[i + 1];
}
var hives = arg("hives");
var out = arg("out");
mkdirSync(out, { recursive: true });
var files = [];
(function walk2(d) {
  for (const f of readdirSync(d)) {
    const p = join(d, f);
    if (statSync(p).isDirectory()) walk2(p);
    else files.push(fromBytes(p.slice(hives.length).replace(/^[\\/]/, ""), new Uint8Array(readFileSync(p))));
  }
})(hives);
var res = await loadEvidence([registryPlugin], files);
var summary = ["hive,bookmark,rows,notes"];
for (const art of res.opened) {
  for (const b of art.bookmarks()) {
    let rows = -1;
    let note = "";
    try {
      const t = b.run();
      rows = t.rows.length;
      note = (t.notes || []).join(" / ").replace(/[\r\n,]/g, " ");
      writeFileSync(join(out, `${art.title}_${b.id}.csv`.replace(/[^\w.-]/g, "_")), tableToCsv(t));
    } catch (e) {
      note = `ERROR ${e instanceof Error ? e.message : String(e)}`.replace(/[\r\n,]/g, " ");
    }
    summary.push(`${art.title},${b.id},${rows},${note}`);
  }
}
writeFileSync(join(out, "_summary.csv"), summary.join("\n"));
console.log(`${res.opened.length} hives, summary in ${join(out, "_summary.csv")}`);
