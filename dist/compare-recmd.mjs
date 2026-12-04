// tools/compare-recmd.ts
import { readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";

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

// src/core/time.ts
var EPOCH_DIFF_100NS = 116444736000000000n;
function filetimeToString(ft) {
  if (ft === 0n) return "";
  if (ft < 0n || ft > 2650467743999999999n) return "";
  const unix100ns = ft - EPOCH_DIFF_100NS;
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

// tools/compare-recmd.ts
var EXAMPLES = 8;
function arg(name) {
  const i = process.argv.indexOf(`--${name}`);
  if (i < 0 || !process.argv[i + 1]) {
    console.error(`Missing --${name}`);
    process.exit(2);
  }
  return process.argv[i + 1];
}
function* parseCsv(text) {
  let i = 0;
  const n = text.length;
  if (text.charCodeAt(0) === 65279) i = 1;
  while (i < n) {
    const row = [];
    for (; ; ) {
      let field = "";
      if (text[i] === '"') {
        i++;
        for (; ; ) {
          const q = text.indexOf('"', i);
          if (q < 0) {
            field += text.slice(i);
            i = n;
            break;
          }
          field += text.slice(i, q);
          i = q + 1;
          if (text[i] === '"') {
            field += '"';
            i++;
          } else break;
        }
      } else {
        let j = i;
        while (j < n && text[j] !== "," && text[j] !== "\n" && text[j] !== "\r") j++;
        field = text.slice(i, j);
        i = j;
      }
      row.push(field);
      if (text[i] === ",") {
        i++;
        continue;
      }
      if (text[i] === "\r") i++;
      if (text[i] === "\n") i++;
      break;
    }
    yield row;
  }
}
function normType(t) {
  return t.toLowerCase().replace(/^reg_?/, "").replace(/[^a-z0-9]/g, "");
}
function normRaw(s) {
  const t = s.trim();
  if (/^([0-9a-fA-F]{2}[-\s:]?)*$/.test(t)) return t.replace(/[^0-9a-fA-F]/g, "").toUpperCase();
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(t)) return Buffer.from(t, "base64").toString("hex").toUpperCase();
  return t.replace(/[^0-9a-fA-F]/g, "").toUpperCase();
}
function normHex(s) {
  return s.replace(/[^0-9a-fA-F]/g, "").toUpperCase();
}
function normText(s) {
  return s.replace(/\u0000/g, "").replace(/\s+/g, " ").trim();
}
function stripRoot(p) {
  const i = p.indexOf("\\");
  return i < 0 ? "" : p.slice(i + 1);
}
var Tally = class {
  counts = /* @__PURE__ */ new Map();
  examples = /* @__PURE__ */ new Map();
  add(kind, example) {
    this.counts.set(kind, (this.counts.get(kind) || 0) + 1);
    const ex = this.examples.get(kind) || [];
    if (ex.length < EXAMPLES) ex.push(example);
    this.examples.set(kind, ex);
  }
};
var clip = (s) => s.length > 80 ? s.slice(0, 80) + "\u2026" : s;
function compareHive(hivePath, dumpPath, lines2) {
  const t0 = Date.now();
  const theirs = /* @__PURE__ */ new Map();
  let header;
  let col = {};
  for (const row of parseCsv(readFileSync(dumpPath, "utf8"))) {
    if (!header) {
      header = row;
      col = Object.fromEntries(row.map((h, i) => [h.trim(), i]));
      continue;
    }
    if (row.length < 4) continue;
    const path = stripRoot(row[col.KeyPath] ?? "").toLowerCase();
    let k = theirs.get(path);
    if (!k) {
      k = { lastWrite: row[col.LastWriteUTC] ?? "", subkeys: Number(row[col.SubkeyCount] || 0), values: Number(row[col.ValueCount] || 0), vals: /* @__PURE__ */ new Map() };
      theirs.set(path, k);
    }
    const vn = row[col.ValueName] ?? "";
    const vt = row[col.ValueType] ?? "";
    if (vn === "" && vt === "") continue;
    const name = vn === "(default)" ? "" : vn;
    k.vals.set(name.toLowerCase(), { type: vt, data: row[col.ValueData] ?? "", raw: row[col.DataRaw] ?? "" });
  }
  const bytes = new Uint8Array(readFileSync(hivePath));
  const hive = new Hive(bytes);
  const ours = /* @__PURE__ */ new Map();
  const stack = [hive.root()];
  while (stack.length) {
    const k = stack.pop();
    ours.set(k.path.toLowerCase(), k);
    for (const s of k.subkeys()) stack.push(s);
  }
  const tally = new Tally();
  let valuesCompared = 0;
  let valuesMatched = 0;
  for (const [path, tk] of theirs) {
    const ok = ours.get(path);
    if (!ok) {
      tally.add("Key in RECmd only", path || "(root)");
      continue;
    }
    const ourTime = filetimeToString(ok.lastWritten).slice(0, 23);
    const theirTime = tk.lastWrite.replace("T", " ").replace(/Z$/, "").replace(/(\.\d{3})\d*/, "$1");
    if (theirTime && ourTime && Math.abs(Date.parse(ourTime + "Z") - Date.parse(theirTime.padEnd(23, "0").slice(0, 23) + "Z")) > 1) {
      tally.add("Key last-write time differs", `${path}: ours ${ourTime} / RECmd ${tk.lastWrite}`);
    }
    if (tk.subkeys !== ok.subkeys().length) tally.add("Subkey count differs", `${path}: ours ${ok.subkeys().length} / RECmd ${tk.subkeys}`);
    const ourVals = new Map(ok.values().map((v) => [v.name.toLowerCase(), v]));
    for (const [vn, tv] of tk.vals) {
      const ov = ourVals.get(vn);
      const where = `${path}\\${vn || "(default)"}`;
      if (!ov) {
        tally.add("Value in RECmd only", where);
        continue;
      }
      valuesCompared++;
      const ot = normType(typeName(ov.type));
      const tt = normType(tv.type);
      let same = true;
      if (ot !== tt && !(ot.startsWith("devproptype") || tt === "unknown" || tt === "filetime")) {
        tally.add(`Type differs (ours ${typeName(ov.type)} / RECmd ${tv.type})`, where);
        same = false;
      }
      const data = ov.data();
      if (tv.raw && tv.raw.trim().length > 0) {
        const ourHex = normHex(hex(data));
        const theirHex = normRaw(tv.raw);
        if (ourHex !== theirHex) {
          tally.add(`Raw data differs (${typeName(ov.type)})`, `${where}: ours ${data.length} bytes ${clip(ourHex)} / RECmd ${theirHex.length / 2} bytes ${clip(theirHex)}`);
          same = false;
        }
      } else if (ov.type === 1 || ov.type === 2 || ov.type === 4 || ov.type === 11) {
        const od = normText(decodeValue(ov.type, data).full);
        const td = normText(tv.data);
        if (od !== td) {
          tally.add(`Decoded data differs (${typeName(ov.type)})`, `${where}: ours "${clip(od)}" / RECmd "${clip(td)}"`);
          same = false;
        }
      }
      if (ov.dataNote) tally.add("Our parser flagged the data", `${where}: ${ov.dataNote}`);
      if (same) valuesMatched++;
    }
    for (const vn of ourVals.keys()) if (!tk.vals.has(vn)) tally.add("Value in ForensicChef only", `${path}\\${vn || "(default)"}`);
  }
  for (const path of ours.keys()) if (!theirs.has(path)) tally.add("Key in ForensicChef only", path || "(root)");
  lines2.push(`## ${basename(hivePath)}`, "");
  lines2.push(`- Keys: ForensicChef ${ours.size}, RECmd ${theirs.size}`);
  lines2.push(`- Values compared: ${valuesCompared}, identical: ${valuesMatched}`);
  lines2.push(`- Parser warnings: ${hive.warnings.length}${hive.warnings.length ? " (first: " + hive.warnings.slice(0, 3).join(" | ") + ")" : ""}`);
  lines2.push(`- Time: ${Date.now() - t0} ms`, "");
  if (!tally.counts.size) lines2.push("No differences.", "");
  for (const [kind, n] of [...tally.counts].sort((a, b) => b[1] - a[1])) {
    lines2.push(`### ${kind}: ${n}`, "");
    for (const ex of tally.examples.get(kind)) lines2.push(`- \`${ex.replace(/`/g, "'")}\``);
    lines2.push("");
  }
}
var hivesDir = arg("hives");
var dumpsDir = arg("dumps");
var out = arg("out");
var hiveFiles = /* @__PURE__ */ new Map();
(function walk(d) {
  for (const f of readdirSync(d)) {
    const p = join(d, f);
    if (statSync(p).isDirectory()) walk(p);
    else hiveFiles.set(f.toLowerCase(), p);
  }
})(hivesDir);
var lines = ["# ForensicChef vs RECmd", "", `Generated ${(/* @__PURE__ */ new Date()).toISOString()}`, ""];
for (const f of readdirSync(dumpsDir)) {
  if (!f.toLowerCase().endsWith(".csv")) continue;
  const hiveName = f.slice(0, -4).toLowerCase();
  const hp = hiveFiles.get(hiveName);
  if (!hp) {
    lines.push(`## ${f}`, "", "No matching hive file found.", "");
    continue;
  }
  try {
    compareHive(hp, join(dumpsDir, f), lines);
  } catch (e) {
    lines.push(`## ${f}`, "", `Error: ${e instanceof Error ? e.stack : String(e)}`, "");
  }
  console.log(`compared ${f}`);
}
writeFileSync(out, lines.join("\n"));
console.log(`report: ${out}`);
