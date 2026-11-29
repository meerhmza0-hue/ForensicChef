// tools/compare-mftecmd.ts
import { createReadStream, openSync, readSync, closeSync, fstatSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { basename } from "node:path";

// src/core/hash.ts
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
    const out = new Uint8Array(32);
    const ov = new DataView(out.buffer);
    for (let k = 0; k < 8; k++) ov.setUint32(k * 4, this.h[k], false);
    return out;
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
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) ov.setUint32(i * 4, h[i], false);
  return out;
}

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

// src/core/bytes.ts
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

// src/plugins/ntfs/structs.ts
var ATTR_NAMES = {
  16: "$STANDARD_INFORMATION",
  32: "$ATTRIBUTE_LIST",
  48: "$FILE_NAME",
  64: "$OBJECT_ID",
  80: "$SECURITY_DESCRIPTOR",
  96: "$VOLUME_NAME",
  112: "$VOLUME_INFORMATION",
  128: "$DATA",
  144: "$INDEX_ROOT",
  160: "$INDEX_ALLOCATION",
  176: "$BITMAP",
  192: "$REPARSE_POINT",
  208: "$EA_INFORMATION",
  224: "$EA",
  240: "$PROPERTY_SET",
  256: "$LOGGED_UTILITY_STREAM"
};
function attrName(type) {
  return ATTR_NAMES[type] ?? `0x${type.toString(16).toUpperCase()}`;
}
var FILE_ATTR = [
  [1, "ReadOnly"],
  [2, "Hidden"],
  [4, "System"],
  [16, "Directory"],
  [32, "Archive"],
  [64, "Device"],
  [128, "Normal"],
  [256, "Temporary"],
  [512, "SparseFile"],
  [1024, "ReparsePoint"],
  [2048, "Compressed"],
  [4096, "Offline"],
  [8192, "NotContentIndexed"],
  [16384, "Encrypted"],
  [32768, "IntegrityStream"],
  [65536, "Virtual"],
  [131072, "NoScrubData"],
  [262144, "RecallOnOpen"],
  [524288, "Pinned"],
  [1048576, "Unpinned"],
  [4194304, "RecallOnDataAccess"],
  [268435456, "IsDirectory (index view)"],
  [536870912, "IsIndexView"]
];
function flagNames(v, table = FILE_ATTR, sep = " | ") {
  if (!v) return "";
  const out = [];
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
function fileAttrNames(v) {
  return flagNames(v, FILE_ATTR);
}
var NAMESPACES = ["POSIX", "Windows", "DOS", "Windows and DOS"];
function fileRef(v, o) {
  const lo = v.getUint32(o, true);
  const hi = v.getUint16(o + 4, true);
  return { entry: hi * 4294967296 + lo, seq: v.getUint16(o + 6, true) };
}
function dv(b) {
  return new DataView(b.buffer, b.byteOffset, b.byteLength);
}
function applyFixups(src, sector = 512) {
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
function parseStdInfo(b, o, len) {
  if (len < 48 || o + 48 > b.length) return void 0;
  const v = dv(b);
  const si = {
    created: v.getBigUint64(o, true),
    modified: v.getBigUint64(o + 8, true),
    recordChanged: v.getBigUint64(o + 16, true),
    accessed: v.getBigUint64(o + 24, true),
    flags: v.getUint32(o + 32, true),
    maxVersions: v.getUint32(o + 36, true),
    version: v.getUint32(o + 40, true),
    classId: v.getUint32(o + 44, true)
  };
  if (len >= 72 && o + 72 <= b.length) {
    si.ownerId = v.getUint32(o + 48, true);
    si.securityId = v.getUint32(o + 52, true);
    si.quota = v.getBigUint64(o + 56, true);
    si.usn = v.getBigUint64(o + 64, true);
  }
  return si;
}
function parseFileName(b, o, len) {
  if (len < 66 || o + 66 > b.length) return void 0;
  const v = dv(b);
  const n = b[o + 64];
  if (o + 66 + n * 2 > b.length || 66 + n * 2 > len) return void 0;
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
    namespace: b[o + 65],
    name: utf16(b.subarray(o + 66, o + 66 + n * 2))
  };
}
function attributes(b, first, end) {
  const out = [];
  const v = dv(b);
  let o = first;
  const stop = Math.min(end, b.length);
  while (o + 16 <= stop) {
    const type = v.getUint32(o, true);
    if (type === 4294967295) break;
    const length = v.getUint32(o + 4, true);
    if (length < 16 || o + length > stop || length % 8) break;
    const nonResident = b[o + 8] !== 0;
    const nameLen = b[o + 9];
    const nameOff = v.getUint16(o + 10, true);
    const name = nameLen && nameOff + nameLen * 2 <= length ? utf16(b.subarray(o + nameOff, o + nameOff + nameLen * 2)) : "";
    const a = { type, offset: o, length, nonResident, name, flags: v.getUint16(o + 12, true), id: v.getUint16(o + 14, true) };
    if (!nonResident) {
      if (length >= 24) {
        a.valueLength = v.getUint32(o + 16, true);
        a.valueOffset = o + v.getUint16(o + 20, true);
        if (a.valueOffset + a.valueLength > o + length) a.valueLength = Math.max(0, o + length - a.valueOffset);
      }
    } else if (length >= 64) {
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
function parseIndexEntry(b, o) {
  if (o + 16 > b.length) return void 0;
  const v = dv(b);
  const e = {
    offset: o,
    file: fileRef(v, o),
    length: v.getUint16(o + 8, true),
    keyLength: v.getUint16(o + 10, true),
    flags: v.getUint32(o + 12, true)
  };
  if (e.keyLength >= 66 && o + 16 + e.keyLength <= b.length) e.fn = parseFileName(b, o + 16, e.keyLength);
  return e;
}

// src/plugins/ntfs/record.ts
function zoneText(b) {
  let s = latin1(b);
  if (b.length >= 2 && b[0] === 255 && b[1] === 254) s = utf16(b.subarray(2));
  return s.replace(/\u0000+$/, "");
}
function reparseTarget(b, o, len) {
  if (len < 8 || o + 8 > b.length) return void 0;
  const v = dv(b);
  const tag = v.getUint32(o, true);
  if (tag !== 2684354572 && tag !== 2684354563) return { tag };
  const base = o + 8 + (tag === 2684354572 ? 12 : 8);
  if (o + 16 > b.length) return { tag };
  const subOff = v.getUint16(o + 8, true);
  const subLen = v.getUint16(o + 10, true);
  const prOff = v.getUint16(o + 12, true);
  const prLen = v.getUint16(o + 14, true);
  const read = (off, n) => n && base + off + n <= b.length ? utf16(b.subarray(base + off, base + off + n)) : "";
  const print = read(prOff, prLen);
  const sub = read(subOff, subLen);
  return { tag, target: print || sub };
}
function parseFileRecord(raw, fixups = true) {
  if (raw.length < 48) return void 0;
  const signature = latin1(raw.subarray(0, 4));
  if (signature !== "FILE" && signature !== "BAAD") return void 0;
  const { bytes, ok } = fixups ? applyFixups(raw) : { bytes: raw.slice(), ok: true };
  const v = dv(bytes);
  const first = v.getUint16(20, true);
  const used = v.getUint32(24, true);
  const rec = {
    signature,
    fixupOk: ok,
    lsn: v.getBigUint64(8, true),
    seq: v.getUint16(16, true),
    links: v.getUint16(18, true),
    flags: v.getUint16(22, true),
    usedSize: used,
    allocatedSize: v.getUint32(28, true),
    base: fileRef(v, 32),
    nextAttrId: v.getUint16(40, true),
    attrs: [],
    fns: [],
    ads: [],
    loggedStreams: [],
    hasAttributeList: false,
    bytes
  };
  if (first >= 48) rec.recordNumber = v.getUint32(44, true);
  if (first < 24 || first >= bytes.length) return rec;
  rec.attrs = attributes(bytes, first, Math.min(bytes.length, used || bytes.length));
  for (const a of rec.attrs) {
    const res = !a.nonResident && a.valueOffset !== void 0 && a.valueLength !== void 0;
    switch (a.type) {
      case 16:
        if (res) rec.si = parseStdInfo(bytes, a.valueOffset, a.valueLength);
        break;
      case 32:
        rec.hasAttributeList = true;
        break;
      case 48:
        if (res) {
          const fn = parseFileName(bytes, a.valueOffset, a.valueLength);
          if (fn) rec.fns.push(fn);
        }
        break;
      case 64:
        if (res && a.valueLength >= 16) rec.objectId = guidAt(bytes, a.valueOffset);
        break;
      case 128: {
        const size = a.nonResident ? Number(a.realSize ?? 0n) : a.valueLength ?? 0;
        if (!a.name) {
          if (!a.nonResident || a.startVcn === 0n) {
            rec.dataSize = size;
            rec.dataResident = !a.nonResident;
          }
        } else if (!a.nonResident || a.startVcn === 0n) {
          const ads = { name: a.name, size, resident: !a.nonResident };
          if (res && a.valueLength <= 4096 && /zone\.identifier|smartscreen/i.test(a.name)) ads.text = zoneText(bytes.subarray(a.valueOffset, a.valueOffset + a.valueLength));
          else if (a.nonResident && /zone\.identifier|smartscreen/i.test(a.name)) ads.text = "(Not in $MFT: this stream is stored in clusters outside the record)";
          rec.ads.push(ads);
        }
        break;
      }
      case 192:
        if (res) {
          const r = reparseTarget(bytes, a.valueOffset, a.valueLength);
          if (r) {
            rec.reparseTag = r.tag;
            rec.reparseTarget = r.target;
          }
        }
        break;
      case 256:
        rec.loggedStreams.push(a.name || "(no name)");
        break;
    }
  }
  return rec;
}
function preferredName(fns) {
  return fns.find((f) => f.namespace === 1 || f.namespace === 3) ?? fns.find((f) => f.namespace === 0) ?? fns[0];
}

// src/plugins/ntfs/table.ts
var PlainTable = class {
  constructor(id, name, description, columns, rows, notes = [], timeKeys = []) {
    this.id = id;
    this.name = name;
    this.description = description;
    this.columns = columns;
    this.rows = rows;
    this.notes = notes;
    this.times = timeKeys.length ? (i) => timeKeys.map((k) => this.rows[i][k] ?? "").filter(Boolean) : void 0;
  }
  times;
  get count() {
    return this.rows.length;
  }
  cell(i, key) {
    return this.rows[i][key] ?? "";
  }
  searchText(i) {
    return Object.values(this.rows[i]).join("");
  }
};
var Grow = class {
  constructor(make, cap = 1024) {
    this.make = make;
    this.arr = make(cap);
  }
  arr;
  length = 0;
  push(v) {
    if (this.length === this.arr.length) {
      const n = this.make(this.arr.length * 2);
      n.set(this.arr);
      this.arr = n;
    }
    this.arr[this.length++] = v;
  }
  get(i) {
    return this.arr[i];
  }
};

// src/plugins/ntfs/mft.ts
var T = (s) => `${s} (UTC)`;
var MFT_COLUMNS = [
  { key: "entry", label: "Entry", mono: true },
  { key: "seq", label: "Sequence", mono: true },
  { key: "inUse", label: "In use" },
  { key: "parentEntry", label: "Parent entry", mono: true },
  { key: "parentSeq", label: "Parent sequence", mono: true },
  { key: "parentPath", label: "Parent path" },
  { key: "name", label: "File name" },
  { key: "ext", label: "Extension" },
  { key: "size", label: "File size", mono: true },
  { key: "links", label: "Link count (record header)", mono: true },
  { key: "dir", label: "Directory" },
  { key: "hasAds", label: "Has ADS" },
  { key: "isAds", label: "Is ADS" },
  { key: "nameType", label: "Name type" },
  { key: "si0", label: T("SI created"), mono: true },
  { key: "fn0", label: T("FN created"), mono: true },
  { key: "si1", label: T("SI modified"), mono: true },
  { key: "fn1", label: T("FN modified"), mono: true },
  { key: "si2", label: T("SI record changed"), mono: true },
  { key: "fn2", label: T("FN record changed"), mono: true },
  { key: "si3", label: T("SI accessed"), mono: true },
  { key: "fn3", label: T("FN accessed"), mono: true },
  { key: "siFlags", label: "SI flags" },
  { key: "usn", label: "Update sequence number", mono: true },
  { key: "lsn", label: "$LogFile sequence number", mono: true },
  { key: "secId", label: "Security ID", mono: true },
  { key: "objectId", label: "Object ID", mono: true },
  { key: "reparse", label: "Reparse target" },
  { key: "lus", label: "Logged utility stream" },
  { key: "zone", label: "Zone.Identifier contents" },
  { key: "pathNote", label: "Path note" },
  { key: "recFlags", label: "Record flags" },
  { key: "note", label: "Record note" }
];
var REC_FLAGS = [[1, "InUse"], [2, "Directory"], [4, "Extension"], [8, "IndexView"]];
var BAD_FIXUP = 1;
var BAAD = 2;
var EXTENSION = 4;
var NO_FN = 8;
var FREE_EXTENSION = 16;
var MftTable = class _MftTable {
  id = "mft";
  name = "$MFT";
  description = "One row per file name and per alternate data stream (ADS), like MFTECmd.";
  columns = MFT_COLUMNS;
  notes = [];
  /** Number of record slots in the file. */
  records = 0;
  recordSize = 1024;
  inUse = 0;
  empty = 0;
  extensions = 0;
  badFixups = 0;
  baad = 0;
  sha256 = "";
  // per record
  seq;
  flags;
  links;
  misc;
  lsn;
  si;
  siFlags;
  usn;
  secId;
  dataSize;
  adsCount;
  /** Row of the name used for paths (-1 when none). */
  pathRow;
  objectId = /* @__PURE__ */ new Map();
  reparse = /* @__PURE__ */ new Map();
  lus = /* @__PURE__ */ new Map();
  /** Base record of each extension record. */
  baseOf = /* @__PURE__ */ new Map();
  /** Data sizes found in freed extension records, resolved once every base record is read. */
  freeExtSize = [];
  // per file name row
  fnRec = new Grow((n) => new Uint32Array(n), 1 << 16);
  fnParent = new Grow((n) => new Float64Array(n), 1 << 16);
  fnPseq = new Grow((n) => new Uint16Array(n), 1 << 16);
  fnNs = new Grow((n) => new Uint8Array(n), 1 << 16);
  fnTimes = new Grow((n) => new BigUint64Array(n), 1 << 18);
  fnName = [];
  /** Short DOS name folded into this row ('' when none). */
  fnDos = [];
  // per ADS row
  adsRec = new Grow((n) => new Uint32Array(n), 1 << 12);
  adsName = [];
  adsSize = [];
  adsText = [];
  /** Display order: >= 0 file name row, < 0 ADS row -(k + 1). */
  order;
  pathMemo = /* @__PURE__ */ new Map();
  get count() {
    return this.order?.length ?? 0;
  }
  static async open(file, progress) {
    const t = new _MftTable();
    const head = await file.readRange(0, 4096);
    const alloc = head.length >= 32 ? head[28] | head[29] << 8 | head[30] << 16 : 0;
    t.recordSize = alloc === 4096 ? 4096 : 1024;
    const n = Math.floor(file.size / t.recordSize);
    t.records = n;
    t.seq = new Uint16Array(n);
    t.flags = new Uint16Array(n);
    t.links = new Uint16Array(n);
    t.misc = new Uint8Array(n);
    t.lsn = new BigUint64Array(n);
    t.si = new BigUint64Array(n * 4);
    t.siFlags = new Uint32Array(n);
    t.usn = new BigUint64Array(n);
    t.secId = new Uint32Array(n);
    t.dataSize = new Float64Array(n).fill(NaN);
    t.adsCount = new Uint16Array(n);
    t.pathRow = new Int32Array(n).fill(-1);
    const adsRowsOf = /* @__PURE__ */ new Map();
    const hash = new Sha256();
    let index = 0;
    for (let off = 0; off < file.size; off += SLICE) {
      const chunk = await file.readRange(off, Math.min(SLICE, file.size - off));
      hash.update(chunk);
      for (let o = 0; o + t.recordSize <= chunk.length && index < n; o += t.recordSize, index++) {
        const raw = chunk.subarray(o, o + t.recordSize);
        if (raw[0] === 0 && raw[1] === 0 && raw[2] === 0 && raw[3] === 0) {
          t.empty++;
          continue;
        }
        const rec = parseFileRecord(raw);
        if (!rec) {
          t.empty++;
          continue;
        }
        t.addRecord(index, rec, adsRowsOf);
      }
      await progress?.(`Reading $MFT records\u2026 ${index.toLocaleString("en-US")} of ${n.toLocaleString("en-US")}`, Math.min(1, (off + SLICE) / file.size));
    }
    t.sha256 = hash.hex();
    t.finish(adsRowsOf);
    return t;
  }
  addRecord(i, rec, adsRowsOf) {
    this.seq[i] = rec.seq;
    this.flags[i] = rec.flags;
    this.links[i] = rec.links;
    this.lsn[i] = rec.lsn;
    if (rec.flags & 1) this.inUse++;
    if (!rec.fixupOk) {
      this.misc[i] |= BAD_FIXUP;
      this.badFixups++;
    }
    if (rec.signature === "BAAD") {
      this.misc[i] |= BAAD;
      this.baad++;
    }
    let owner = i;
    if (rec.base.entry !== 0 && rec.base.entry < this.records && rec.base.entry !== i) {
      this.baseOf.set(i, rec.base.entry);
      if (rec.flags & 1) {
        owner = rec.base.entry;
        this.misc[i] |= EXTENSION;
        this.extensions++;
      } else {
        this.misc[i] |= FREE_EXTENSION;
        if (rec.dataSize !== void 0) this.freeExtSize.push({ base: rec.base.entry, seq: rec.base.seq, size: rec.dataSize });
      }
    }
    if (owner === i && rec.si) {
      this.si[i * 4] = rec.si.created;
      this.si[i * 4 + 1] = rec.si.modified;
      this.si[i * 4 + 2] = rec.si.recordChanged;
      this.si[i * 4 + 3] = rec.si.accessed;
      this.siFlags[i] = rec.si.flags;
      this.usn[i] = rec.si.usn ?? 0n;
      this.secId[i] = rec.si.securityId ?? 0;
    }
    if (rec.dataSize !== void 0 && Number.isNaN(this.dataSize[owner])) this.dataSize[owner] = rec.dataSize;
    if (rec.objectId) this.objectId.set(owner, rec.objectId);
    if (rec.reparseTarget) this.reparse.set(owner, rec.reparseTarget);
    if (rec.loggedStreams.length) this.lus.set(owner, [this.lus.get(owner), ...rec.loggedStreams].filter(Boolean).join(", "));
    for (const fn of rec.fns) {
      const row = this.fnName.length;
      this.fnRec.push(owner);
      this.fnParent.push(fn.parent.entry);
      this.fnPseq.push(fn.parent.seq);
      this.fnNs.push(fn.namespace);
      this.fnTimes.push(fn.created);
      this.fnTimes.push(fn.modified);
      this.fnTimes.push(fn.recordChanged);
      this.fnTimes.push(fn.accessed);
      this.fnName.push(fn.name);
      this.fnDos.push("");
      void row;
    }
    for (const a of rec.ads) {
      const k = this.adsName.length;
      this.adsRec.push(owner);
      this.adsName.push(a.name);
      this.adsSize.push(a.size);
      this.adsText.push(a.text ?? "");
      this.adsCount[owner]++;
      adsRowsOf.set(owner, [...adsRowsOf.get(owner) ?? [], k]);
    }
  }
  /** Fold DOS names into their long name's row, pick path names, build the display order. */
  finish(adsRowsOf) {
    for (const x of this.freeExtSize) {
      if (this.flags[x.base] & 1) continue;
      if (this.seq[x.base] !== x.seq && this.seq[x.base] !== (x.seq + 1 & 65535)) continue;
      if (Number.isNaN(this.dataSize[x.base])) this.dataSize[x.base] = x.size;
    }
    this.freeExtSize = [];
    const total = this.fnName.length;
    const start = new Uint32Array(this.records + 1);
    for (let x = 0; x < total; x++) start[this.fnRec.get(x) + 1]++;
    for (let r = 0; r < this.records; r++) start[r + 1] += start[r];
    const fill = start.slice(0, this.records);
    const grouped = new Uint32Array(total);
    for (let x = 0; x < total; x++) grouped[fill[this.fnRec.get(x)]++] = x;
    const order = [];
    for (let r = 0; r < this.records; r++) {
      if (this.misc[r] & EXTENSION) continue;
      const rows = Array.from(grouped.subarray(start[r], start[r + 1]));
      const shown = [];
      const dos = rows.filter((x) => this.fnNs.get(x) === 2);
      for (const x of rows) {
        if (this.fnNs.get(x) === 2 && rows.length > 1 && rows.some((y) => this.fnNs.get(y) !== 2)) continue;
        shown.push(x);
      }
      for (const d of dos) {
        const host = shown.find((x) => x !== d && this.fnNs.get(x) === 1 && this.fnParent.get(x) === this.fnParent.get(d));
        if (host !== void 0) this.fnDos[host] = this.fnName[d];
      }
      if (rows.length) {
        const names = rows.map((x) => ({ namespace: this.fnNs.get(x), x }));
        const pref = names.find((f) => f.namespace === 1 || f.namespace === 3) ?? names.find((f) => f.namespace === 0) ?? names[0];
        this.pathRow[r] = pref.x;
      }
      if (!rows.length) {
        if (!this.seq[r] && !this.flags[r] && !this.lsn[r]) continue;
        this.misc[r] |= NO_FN;
        const row = this.fnName.length;
        this.fnRec.push(r);
        this.fnParent.push(NaN);
        this.fnPseq.push(0);
        this.fnNs.push(255);
        for (let k = 0; k < 4; k++) this.fnTimes.push(0n);
        this.fnName.push("");
        this.fnDos.push("");
        shown.push(row);
      }
      for (const x of shown) order.push(x);
      for (const k of adsRowsOf.get(r) ?? []) order.push(-(k + 1));
    }
    this.order = Int32Array.from(order);
    void preferredName;
  }
  /** Path of a directory entry, like MFTECmd's ".\Windows\System32". */
  dirPath(entry, depth = 0) {
    if (entry === 5) return { path: ".", note: "" };
    const memo = this.pathMemo.get(entry);
    if (memo) return memo;
    let out;
    if (depth > 255) out = { path: "", note: "Folder chain too deep (loop?)" };
    else if (!(entry >= 0 && entry < this.records) || this.pathRow[entry] < 0) out = { path: "", note: `Parent entry ${entry} has no file name in this $MFT` };
    else {
      const row = this.pathRow[entry];
      const parent = this.fnParent.get(row);
      const pseq = this.fnPseq.get(row);
      const up = this.parentPath(parent, pseq, depth + 1);
      out = up.path ? { path: `${up.path}\\${this.fnName[row]}`, note: up.note } : { path: "", note: up.note };
    }
    if (this.pathMemo.size < 2e6) this.pathMemo.set(entry, out);
    return out;
  }
  /** Path of the folder a name points to, checking the stored sequence number. */
  parentPath(parent, pseq, depth = 0) {
    if (!Number.isFinite(parent)) return { path: "", note: "" };
    if (parent === 5) return { path: ".", note: "" };
    if (parent >= this.records) return { path: "", note: `Parent entry ${parent} is past the end of this $MFT` };
    const cur = this.seq[parent];
    const inUse = (this.flags[parent] & 1) === 1;
    if (cur !== pseq && !(!inUse && cur === pseq + 1)) {
      return { path: "", note: `Parent entry ${parent} now has sequence ${cur}; this name points to sequence ${pseq}` };
    }
    return this.dirPath(parent, depth);
  }
  fnTime(row, k) {
    return filetimeToString(this.fnTimes.get(row * 4 + k));
  }
  cell(i, key) {
    const o = this.order[i];
    const ads = o < 0 ? -(o + 1) : -1;
    const row = o >= 0 ? o : this.pathRow[this.adsRec.get(ads)];
    const r = o >= 0 ? this.fnRec.get(o) : this.adsRec.get(ads);
    const hasName = row >= 0 && this.fnNs.get(row) !== 255;
    switch (key) {
      case "entry":
        return String(r);
      case "seq":
        return String(this.seq[r]);
      case "inUse":
        return this.flags[r] & 1 ? "Yes" : "No";
      case "parentEntry":
        return hasName ? String(this.fnParent.get(row)) : "";
      case "parentSeq":
        return hasName ? String(this.fnPseq.get(row)) : "";
      case "parentPath":
        return hasName ? this.parentPath(this.fnParent.get(row), this.fnPseq.get(row)).path : "";
      case "pathNote":
        return hasName ? this.parentPath(this.fnParent.get(row), this.fnPseq.get(row)).note : "";
      case "name": {
        const base = hasName ? this.fnName[row] : "";
        return ads >= 0 ? `${base}:${this.adsName[ads]}` : base;
      }
      case "ext": {
        if (ads >= 0 || !hasName) return "";
        if (this.flags[r] & 2) return "";
        const n = this.fnName[row];
        const d = n.lastIndexOf(".");
        return d > 0 ? n.slice(d) : "";
      }
      case "size": {
        if (ads >= 0) return String(this.adsSize[ads]);
        const s = this.dataSize[r];
        return Number.isNaN(s) ? "" : String(s);
      }
      case "links":
        return String(this.links[r]);
      case "dir":
        return this.flags[r] & 2 ? "Yes" : "No";
      case "hasAds":
        return this.adsCount[r] ? "Yes" : "No";
      case "isAds":
        return ads >= 0 ? "Yes" : "No";
      case "nameType": {
        if (!hasName || ads >= 0) return "";
        const ns = this.fnNs.get(row);
        const dos = this.fnDos[row];
        return (NAMESPACES[ns] ?? String(ns)) + (dos ? ` (DOS name ${dos})` : "");
      }
      case "si0":
      case "si1":
      case "si2":
      case "si3":
        return filetimeToString(this.si[r * 4 + Number(key[2])]);
      case "fn0":
      case "fn1":
      case "fn2":
      case "fn3":
        return hasName && ads < 0 ? this.fnTime(row, Number(key[2])) : "";
      case "siFlags":
        return fileAttrNames(this.siFlags[r]);
      case "usn":
        return this.usn[r] ? this.usn[r].toString() : "";
      case "lsn":
        return this.lsn[r] ? this.lsn[r].toString() : "";
      case "secId":
        return this.secId[r] ? String(this.secId[r]) : "";
      case "objectId":
        return this.objectId.get(r) ?? "";
      case "reparse":
        return this.reparse.get(r) ?? "";
      case "lus":
        return this.lus.get(r) ?? "";
      case "zone":
        return ads >= 0 ? this.adsText[ads] : "";
      case "recFlags":
        return flagNames(this.flags[r], REC_FLAGS);
      case "note": {
        const m = this.misc[r];
        const out = [];
        if (m & BAAD) out.push("Signature BAAD (Windows marked the record bad)");
        if (m & BAD_FIXUP) out.push("Update sequence check failed (torn or partial write)");
        if (m & NO_FN) out.push("No $FILE_NAME attribute");
        if (m & FREE_EXTENSION) out.push(`Extension record not in use (its base reference is entry ${this.baseOf.get(r)})`);
        return out.join("; ");
      }
    }
    return "";
  }
  searchHint = "Search names, paths, entry numbers. Enter";
  searchText(i) {
    return `${this.cell(i, "name")}${this.cell(i, "parentPath")}${this.cell(i, "entry")}`;
  }
  times(i) {
    const out = [];
    for (const k of ["si0", "si1", "si2", "si3", "fn0", "fn1", "fn2", "fn3"]) {
      const v = this.cell(i, k);
      if (v) out.push(v);
    }
    return out;
  }
  sortKey(i, key) {
    const o = this.order[i];
    const r = o >= 0 ? this.fnRec.get(o) : this.adsRec.get(-(o + 1));
    if (key === "entry") return r;
    if (key === "size") {
      const v = this.cell(i, "size");
      return v ? Number(v) : void 0;
    }
    if (key.startsWith("si") && key.length === 3) return this.si[r * 4 + Number(key[2])] || void 0;
    if (key.startsWith("fn") && key.length === 3) {
      const row = o >= 0 ? o : -1;
      return row >= 0 && this.fnNs.get(row) !== 255 ? this.fnTimes.get(row * 4 + Number(key[2])) || void 0 : void 0;
    }
    if (key === "usn") return this.usn[r] || void 0;
    if (key === "lsn") return this.lsn[r] || void 0;
    return this.cell(i, key) || void 0;
  }
  // ---- lookups used by other NTFS views ----
  /** Name and full path of a record (for $J and $LogFile rows). */
  fullPath(entry, seq) {
    if (!(entry >= 0 && entry < this.records)) return "";
    if (seq !== void 0 && this.seq[entry] !== seq && !((this.flags[entry] & 1) === 0 && this.seq[entry] === seq + 1)) return "";
    const p = entry === 5 ? { path: ".", note: "" } : this.dirPath(entry);
    return p.path;
  }
  /** Row indexes (display order) of one entry. */
  rowsOf(entry) {
    const out = [];
    for (let i = 0; i < this.order.length; i++) {
      const o = this.order[i];
      const r = o >= 0 ? this.fnRec.get(o) : this.adsRec.get(-(o + 1));
      if (r === entry) out.push(i);
      else if (r > entry && out.length) break;
    }
    return out;
  }
};

// src/plugins/ntfs/i30.ts
var MIN_FT = 119600064000000000n;
var MAX_FT = 159548256000000000n;
function plausible(fn) {
  if (!fn || !fn.name || fn.namespace > 3) return false;
  for (const t of [fn.created, fn.modified, fn.recordChanged, fn.accessed]) if (t < MIN_FT || t > MAX_FT) return false;
  if (fn.allocatedSize < fn.realSize && fn.allocatedSize !== 0n) return false;
  for (let i = 0; i < fn.name.length; i++) if (fn.name.charCodeAt(i) < 32) return false;
  return true;
}
function parseI30(file, blockSize = 4096) {
  const out = { blocks: 0, badFixups: 0, entries: [] };
  for (let b = 0; b + 40 <= file.length; b += blockSize) {
    if (latin1(file.subarray(b, b + 4)) !== "INDX") continue;
    out.blocks++;
    const { bytes, ok } = applyFixups(file.subarray(b, Math.min(file.length, b + blockSize)));
    if (!ok) out.badFixups++;
    const v = dv(bytes);
    const vcn = v.getBigUint64(16, true);
    const first = 24 + v.getUint32(24, true);
    const used = 24 + v.getUint32(28, true);
    const alloc = Math.min(bytes.length, 24 + v.getUint32(32, true));
    let o = first;
    const seen = /* @__PURE__ */ new Set();
    while (o + 16 <= Math.min(used, bytes.length)) {
      const e = parseIndexEntry(bytes, o);
      if (!e || e.length < 16) break;
      if (e.flags & 2) break;
      if (e.fn) {
        out.entries.push({ offset: b + o, fromSlack: false, file: e.file, fn: e.fn, blockVcn: vcn });
        seen.add(o);
      }
      o += e.length;
    }
    for (let s = used + 7 & ~7; s + 82 <= alloc; s += 8) {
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
var T2 = (s) => `${s} (UTC)`;
var I30_COLUMNS = [
  { key: "offset", label: "Offset", mono: true },
  { key: "slack", label: "From slack" },
  { key: "entry", label: "Entry", mono: true },
  { key: "seq", label: "Sequence", mono: true },
  { key: "name", label: "File name" },
  { key: "nameType", label: "Name type" },
  { key: "flags", label: "Flags" },
  { key: "parentEntry", label: "Parent entry", mono: true },
  { key: "parentSeq", label: "Parent sequence", mono: true },
  { key: "parentPath", label: "Parent path" },
  { key: "c", label: T2("Created"), mono: true },
  { key: "m", label: T2("Modified"), mono: true },
  { key: "r", label: T2("Record changed"), mono: true },
  { key: "a", label: T2("Accessed"), mono: true },
  { key: "alloc", label: "Allocated size", mono: true },
  { key: "real", label: "Real size", mono: true },
  { key: "vcn", label: "Block VCN", mono: true }
];
function i30Table(id, name, res, parentPath) {
  const rows = res.entries.map((e) => ({
    offset: `0x${e.offset.toString(16).toUpperCase()}`,
    slack: e.fromSlack ? "Yes" : "No",
    entry: String(e.file.entry),
    seq: String(e.file.seq),
    name: e.fn.name,
    nameType: NAMESPACES[e.fn.namespace] ?? String(e.fn.namespace),
    flags: fileAttrNames(e.fn.flags),
    parentEntry: String(e.fn.parent.entry),
    parentSeq: String(e.fn.parent.seq),
    parentPath: parentPath ? parentPath(e.fn.parent.entry, e.fn.parent.seq) : "",
    c: filetimeToString(e.fn.created),
    m: filetimeToString(e.fn.modified),
    r: filetimeToString(e.fn.recordChanged),
    a: filetimeToString(e.fn.accessed),
    alloc: e.fn.allocatedSize.toString(),
    real: e.fn.realSize.toString(),
    vcn: e.blockVcn.toString()
  }));
  const notes = ["Slack entries are names left in unused index space. They can show files that were deleted or renamed; they are read as found and can be partly overwritten."];
  if (res.badFixups) notes.push(`${res.badFixups} INDX block(s) failed the update sequence check.`);
  return new PlainTable(id, name, `Directory index: ${res.blocks} INDX block(s), ${res.entries.filter((e) => !e.fromSlack).length} active and ${res.entries.filter((e) => e.fromSlack).length} slack entries.`, I30_COLUMNS, rows, notes, ["c", "m", "r", "a"]);
}

// src/plugins/ntfs/boot.ts
function rawHex(b, o, n) {
  let s = "";
  for (let i = 0; i < n && o + i < b.length; i++) s += (i ? " " : "") + b[o + i].toString(16).padStart(2, "0").toUpperCase();
  return s;
}
function hexOf(n, w) {
  return "0x" + n.toString(16).toUpperCase().padStart(w, "0");
}
function serial64(v) {
  const s = v.toString(16).toUpperCase().padStart(16, "0");
  return `${s.slice(0, 4)}-${s.slice(4, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}`;
}
function serial32(v) {
  const s = (v >>> 0).toString(16).toUpperCase().padStart(8, "0");
  return `${s.slice(0, 4)}-${s.slice(4)}`;
}
function recordSize(raw, cluster) {
  const s = raw > 127 ? raw - 256 : raw;
  return s < 0 ? 2 ** -s : s * cluster;
}
function bootKind(b) {
  if (b.length < 512) return "Unknown";
  const oem = latin1(b.subarray(3, 11));
  if (oem === "NTFS    ") return "NTFS";
  if (oem === "-FVE-FS-") return "BitLocker";
  if (oem === "EXFAT   ") return "exFAT";
  if (oem.startsWith("ReFS")) return "ReFS";
  if (latin1(b.subarray(82, 90)) === "FAT32   ") return "FAT32";
  if (latin1(b.subarray(54, 59)) === "FAT16" || latin1(b.subarray(54, 59)) === "FAT12") return latin1(b.subarray(54, 59));
  return "Unknown";
}
function parseBootSector(b) {
  const fs = bootKind(b);
  const v = dv(b);
  const fields = [];
  const add = (offset, size, name, value, meaning) => fields.push({ offset, size, name, value, raw: rawHex(b, offset, size), meaning });
  const u8 = (o) => b[o];
  const u16 = (o) => v.getUint16(o, true);
  const u32 = (o) => v.getUint32(o, true);
  const u64 = (o) => v.getBigUint64(o, true);
  const oem = b.length >= 11 ? latin1(b.subarray(3, 11)) : "";
  const out = { fs, oem, fields, signatureOk: b.length >= 512 && b[510] === 85 && b[511] === 170, bootCodeSha256: "" };
  if (b.length < 512) return out;
  add(0, 3, "Jump instruction", rawHex(b, 0, 3));
  add(3, 8, "OEM ID", JSON.stringify(oem));
  if (fs === "NTFS" || fs === "BitLocker") {
    const bps = u16(11);
    const spcRaw = u8(13);
    const spc = spcRaw > 128 ? 2 ** (256 - spcRaw) : spcRaw;
    const cluster = bps * spc;
    add(11, 2, "Bytes per sector", String(bps));
    add(13, 1, "Sectors per cluster", String(spcRaw), spcRaw > 128 ? `2^${256 - spcRaw} = ${spc} sectors` : `cluster size ${cluster.toLocaleString("en-US")} bytes`);
    add(14, 2, "Reserved sectors", String(u16(14)));
    add(21, 1, "Media descriptor", hexOf(u8(21), 2), u8(21) === 248 ? "fixed disk" : void 0);
    add(24, 2, "Sectors per track", String(u16(24)));
    add(26, 2, "Number of heads", String(u16(26)));
    add(28, 4, "Hidden sectors", String(u32(28)), "sectors before this volume on the disk (partition start LBA)");
    if (fs === "NTFS") {
      const total = u64(40);
      const mft = u64(48);
      const mirr = u64(56);
      const recRaw = u8(64);
      const idxRaw = u8(68);
      const rec = recordSize(recRaw, cluster);
      const idx = recordSize(idxRaw, cluster);
      const ser = u64(72);
      add(40, 8, "Total sectors", total.toString(), `${(Number(total) * bps).toLocaleString("en-US")} bytes`);
      add(48, 8, "$MFT cluster number", mft.toString(), `byte offset ${(Number(mft) * cluster).toLocaleString("en-US")} in the volume`);
      add(56, 8, "$MFTMirr cluster number", mirr.toString(), `byte offset ${(Number(mirr) * cluster).toLocaleString("en-US")} in the volume`);
      add(64, 1, "MFT record size", hexOf(recRaw, 2), `${rec.toLocaleString("en-US")} bytes`);
      add(68, 1, "Index record size", hexOf(idxRaw, 2), `${idx.toLocaleString("en-US")} bytes`);
      add(72, 8, "Volume serial number", hexOf(ser, 16), `${serial64(ser)}; the low 32 bits ${serial32(Number(ser & 0xffffffffn))} are the serial shown by vol, LNK files and Prefetch`);
      add(80, 4, "Checksum", hexOf(u32(80), 8));
      out.bytesPerSector = bps;
      out.clusterSize = cluster;
      out.totalSectors = Number(total);
      out.mftRecordSize = rec;
      out.indexRecordSize = idx;
      out.mftCluster = Number(mft);
      out.serial = serial64(ser);
      out.serial32 = serial32(Number(ser & 0xffffffffn));
    } else {
      add(40, 8, "Total sectors", u64(40).toString());
      add(160, 16, "BitLocker identifier", rawHex(b, 160, 16));
      out.bytesPerSector = bps;
      out.clusterSize = cluster;
      out.totalSectors = Number(u64(40)) || u32(32) || u16(19);
    }
  } else if (fs === "FAT32" || fs === "FAT16" || fs === "FAT12") {
    const bps = u16(11);
    const spc = u8(13);
    add(11, 2, "Bytes per sector", String(bps));
    add(13, 1, "Sectors per cluster", String(spc), `cluster size ${(bps * spc).toLocaleString("en-US")} bytes`);
    add(14, 2, "Reserved sectors", String(u16(14)));
    add(16, 1, "Number of FATs", String(u8(16)));
    add(21, 1, "Media descriptor", hexOf(u8(21), 2));
    add(28, 4, "Hidden sectors", String(u32(28)), "sectors before this volume on the disk");
    const total = u16(19) || u32(32);
    add(u16(19) ? 19 : 32, u16(19) ? 2 : 4, "Total sectors", String(total));
    const so = fs === "FAT32" ? 67 : 39;
    const lo = fs === "FAT32" ? 71 : 43;
    if (fs === "FAT32") {
      add(36, 4, "Sectors per FAT", String(u32(36)));
      add(44, 4, "Root directory cluster", String(u32(44)));
    }
    const ser = u32(so);
    add(so, 4, "Volume serial number", hexOf(ser, 8), serial32(ser));
    add(lo, 11, "Volume label", JSON.stringify(latin1(b.subarray(lo, lo + 11))));
    out.bytesPerSector = bps;
    out.clusterSize = bps * spc;
    out.totalSectors = total;
    out.serial = serial32(ser);
    out.serial32 = serial32(ser);
  } else if (fs === "exFAT") {
    const bpsShift = u8(108);
    const spcShift = u8(109);
    add(64, 8, "Partition offset (sectors)", u64(64).toString());
    add(72, 8, "Volume length (sectors)", u64(72).toString());
    add(80, 4, "FAT offset (sectors)", String(u32(80)));
    add(84, 4, "FAT length (sectors)", String(u32(84)));
    add(88, 4, "Cluster heap offset (sectors)", String(u32(88)));
    add(92, 4, "Cluster count", String(u32(92)));
    add(96, 4, "Root directory cluster", String(u32(96)));
    const ser = u32(100);
    add(100, 4, "Volume serial number", hexOf(ser, 8), serial32(ser));
    add(104, 2, "File system revision", `${u8(105)}.${u8(104).toString().padStart(2, "0")}`);
    add(108, 1, "Bytes per sector shift", String(bpsShift), `${2 ** bpsShift} bytes`);
    add(109, 1, "Sectors per cluster shift", String(spcShift), `${2 ** spcShift} sectors`);
    out.bytesPerSector = 2 ** bpsShift;
    out.clusterSize = 2 ** (bpsShift + spcShift);
    out.totalSectors = Number(u64(72));
    out.serial = serial32(ser);
    out.serial32 = serial32(ser);
  } else if (fs === "ReFS") {
    add(16, 4, "Identifier", JSON.stringify(latin1(b.subarray(16, 20))));
    add(24, 8, "Total sectors", u64(24).toString());
    add(32, 4, "Bytes per sector", String(u32(32)));
    add(36, 4, "Sectors per cluster", String(u32(36)));
    add(40, 2, "Version", `${u8(40)}.${u8(41)}`);
    const ser = u64(56);
    add(56, 8, "Volume serial number", hexOf(ser, 16), serial64(ser));
    out.bytesPerSector = u32(32);
    out.clusterSize = u32(32) * u32(36);
    out.totalSectors = Number(u64(24));
    out.serial = serial64(ser);
    out.serial32 = serial32(Number(ser & 0xffffffffn));
  }
  const codeStart = fs === "NTFS" || fs === "BitLocker" ? 84 : fs === "FAT32" ? 90 : fs === "exFAT" ? 120 : 62;
  const code = b.subarray(codeStart, 510);
  out.bootCodeSha256 = [...sha256(code)].map((x) => x.toString(16).padStart(2, "0")).join("");
  add(codeStart, 510 - codeStart, "Boot code", `${510 - codeStart} bytes`, `SHA-256 ${out.bootCodeSha256}`);
  add(510, 2, "End of sector marker", rawHex(b, 510, 2), out.signatureOk ? void 0 : "expected 55 AA");
  return out;
}

// tools/compare-mftecmd.ts
var EXAMPLES = 8;
function opt(name) {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : void 0;
}
function nodeFile(path2) {
  const fd = openSync(path2, "r");
  const size = fstatSync(fd).size;
  const readRange = async (offset, length) => {
    const n = Math.max(0, Math.min(length, size - offset));
    const b = new Uint8Array(n);
    let got = 0;
    while (got < n) {
      const r = readSync(fd, b, got, n - got, offset + got);
      if (r <= 0) break;
      got += r;
    }
    return got === n ? b : b.subarray(0, got);
  };
  return {
    name: basename(path2),
    path: path2,
    size,
    peek: (n) => readRange(0, n),
    read: () => readRange(0, size),
    readRange,
    close: () => closeSync(fd)
  };
}
async function sha256Of(path2) {
  const h = createHash("sha256");
  for await (const c of createReadStream(path2, { highWaterMark: 16 * 1024 * 1024 })) h.update(c);
  return h.digest("hex");
}
async function* csvRows(path2) {
  let row = [];
  let field = "";
  let inQ = false;
  let quoteSeen = false;
  let first = true;
  for await (const chunk of createReadStream(path2, { encoding: "utf8", highWaterMark: 4 * 1024 * 1024 })) {
    let s = chunk;
    if (first) {
      if (s.charCodeAt(0) === 65279) s = s.slice(1);
      first = false;
    }
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (inQ) {
        if (c === '"') {
          inQ = false;
          quoteSeen = true;
        } else field += c;
        continue;
      }
      if (c === '"') {
        if (quoteSeen) field += '"';
        inQ = true;
        continue;
      }
      quoteSeen = false;
      if (c === ",") {
        row.push(field);
        field = "";
        continue;
      }
      if (c === "\r") continue;
      if (c === "\n") {
        row.push(field);
        field = "";
        yield row;
        row = [];
        continue;
      }
      field += c;
    }
  }
  if (field || row.length) {
    row.push(field);
    yield row;
  }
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
  write(lines) {
    if (!this.counts.size) {
      lines.push("No differences.", "");
      return;
    }
    lines.push("| Difference | Rows |", "|---|---:|");
    for (const [k, n] of [...this.counts].sort((a, b) => b[1] - a[1])) lines.push(`| ${k} | ${n.toLocaleString("en-US")} |`);
    lines.push("");
    for (const [k, ex] of this.examples) {
      lines.push(`**${k}**`, "");
      for (const e of ex) lines.push(`- ${e.replace(/\|/g, "\\|")}`);
      lines.push("");
    }
  }
};
var clip = (s) => s.length > 90 ? s.slice(0, 90) + "\u2026" : s;
var bool = (s) => /^(true|yes)$/i.test(s) ? "yes" : /^(false|no)$/i.test(s) ? "no" : s.toLowerCase();
var num = (s) => s === "" ? "0" : s.replace(/^0+(?=\d)/, "");
var time = (s) => s.replace(/(\.\d*?)0+$/, "$1").replace(/\.$/, "");
var flags = (s) => s.replace(/\s*\(index view\)/gi, "").replace(/^none$/i, "").split(/[|,]/).map((x) => x.trim().toLowerCase().replace(/[^a-z0-9]/g, "")).filter(Boolean).sort().join("|");
var hexOnly = (s) => s.replace(/[^0-9a-fA-F]/g, "").toUpperCase();
var text = (s) => s.replace(/\u0000/g, "").replace(/\s+/g, " ").trim();
var path = (s) => (/^\.\\PathUnknown\\/i.test(s) ? "" : s).replace(/^\.\\?/, "").replace(/\\+$/, "").toLowerCase();
var serialNorm = (s) => (/\s/.test(s.trim()) ? s.trim().split(/\s+/).reverse().join("") : s).replace(/[^0-9a-fA-F]/g, "").toUpperCase();
var nameType = (s) => {
  const t = s.replace(/\s*\(DOS name.*\)$/, "").toLowerCase().replace(/[^a-z]/g, "");
  return t === "windowsanddos" ? "doswindows" : t;
};
function colIndex(header, names) {
  const low = header.map((h) => h.trim().toLowerCase());
  for (const n of names) {
    const i = low.indexOf(n.toLowerCase());
    if (i >= 0) return i;
  }
  return -1;
}
var MFT_FIELDS = [
  { theirs: ["InUse"], ours: "inUse", norm: bool },
  { theirs: ["ParentPath"], ours: "parentPath", norm: path },
  { theirs: ["Extension"], ours: "ext", norm: (s) => s.toLowerCase() },
  { theirs: ["FileSize"], ours: "size", norm: num },
  { theirs: ["ReferenceCount"], ours: "links", norm: num },
  { theirs: ["ReparseTarget"], ours: "reparse", norm: text },
  { theirs: ["IsDirectory"], ours: "dir", norm: bool },
  { theirs: ["HasAds"], ours: "hasAds", norm: bool },
  { theirs: ["IsAds"], ours: "isAds", norm: bool },
  { theirs: ["SiFlags"], ours: "siFlags", norm: flags },
  { theirs: ["NameType"], ours: "nameType", norm: nameType },
  { theirs: ["Created0x10"], ours: "si0", norm: time },
  { theirs: ["Created0x30"], ours: "fn0", norm: time },
  { theirs: ["LastModified0x10"], ours: "si1", norm: time },
  { theirs: ["LastModified0x30"], ours: "fn1", norm: time },
  { theirs: ["LastRecordChange0x10"], ours: "si2", norm: time },
  { theirs: ["LastRecordChange0x30"], ours: "fn2", norm: time },
  { theirs: ["LastAccess0x10"], ours: "si3", norm: time },
  { theirs: ["LastAccess0x30"], ours: "fn3", norm: time },
  { theirs: ["UpdateSequenceNumber"], ours: "usn", norm: num },
  { theirs: ["LogfileSequenceNumber"], ours: "lsn", norm: num },
  { theirs: ["SecurityId"], ours: "secId", norm: num },
  { theirs: ["ObjectIdFileDroid"], ours: "objectId", norm: (s) => hexOnly(s).replace(/^0+$/, "") },
  { theirs: ["LoggedUtilStream"], ours: "lus", norm: text },
  { theirs: ["ZoneIdContents"], ours: "zone", norm: text }
];
function compareFields(fields, their, ours, id, t) {
  for (const f of fields) {
    if (f.i < 0) continue;
    const a = f.norm(their[f.i] ?? "");
    const b = f.norm(ours(f.ours));
    if (a === b) continue;
    const blankA = a === "" || a === "0";
    const blankB = b === "" || b === "0";
    const kind = blankA && !blankB ? `${f.name}: blank in MFTECmd, set in ForensicChef` : blankB && !blankA ? `${f.name}: set in MFTECmd, blank in ForensicChef` : `${f.name}: different`;
    t.add(kind, `${id}: MFTECmd "${clip(their[f.i] ?? "")}", ForensicChef "${clip(ours(f.ours))}"`);
  }
}
async function compareMft(mftPath, csvPath, lines) {
  const t0 = Date.now();
  const f = nodeFile(mftPath);
  const m = await MftTable.open(f);
  f.close();
  const openMs = Date.now() - t0;
  const mem = process.memoryUsage();
  lines.push(`## $MFT`, "", `- File: \`${mftPath}\` (${f.size.toLocaleString("en-US")} bytes)`, `- ForensicChef: ${m.records.toLocaleString("en-US")} records, ${m.inUse.toLocaleString("en-US")} in use, ${m.count.toLocaleString("en-US")} rows, read in ${(openMs / 1e3).toFixed(1)} s, heap ${(mem.heapUsed / 1048576).toFixed(0)} MB, RSS ${(mem.rss / 1048576).toFixed(0)} MB`, `- SHA-256 while reading: ${m.sha256}`);
  const key = (e, s, p, n) => `${e}|${s}|${p}|${n.toLowerCase()}`;
  const index = /* @__PURE__ */ new Map();
  for (let i = 0; i < m.count; i++) {
    const ads = m.cell(i, "isAds") === "Yes";
    const k = key(m.cell(i, "entry"), m.cell(i, "seq"), ads ? "ads" : m.cell(i, "parentEntry"), m.cell(i, "name"));
    const had = index.get(k);
    if (had === void 0) index.set(k, i);
    else if (Array.isArray(had)) had.push(i);
    else index.set(k, [had, i]);
  }
  const matched = new Uint8Array(m.count);
  const t = new Tally();
  let header;
  let fields = [];
  let ie = -1, is = -1, ip = -1, iname = -1, iads = -1;
  let theirs = 0, onlyTheirs = 0, adsRepeats = 0;
  for await (const row of csvRows(csvPath)) {
    if (!header) {
      header = row;
      ie = colIndex(header, ["EntryNumber"]);
      is = colIndex(header, ["SequenceNumber"]);
      ip = colIndex(header, ["ParentEntryNumber"]);
      iname = colIndex(header, ["FileName"]);
      iads = colIndex(header, ["IsAds"]);
      fields = MFT_FIELDS.map((x) => ({ name: x.theirs[0], i: colIndex(header, x.theirs), ours: x.ours, norm: x.norm }));
      const missing = fields.filter((x) => x.i < 0).map((x) => x.name);
      lines.push(`- MFTECmd columns: ${header.join(", ")}`);
      if (missing.length) lines.push(`- Not compared (column not in this CSV): ${missing.join(", ")}`);
      continue;
    }
    if (row.length < 3) continue;
    theirs++;
    const theirAds = bool(row[iads] ?? "") === "yes";
    const k = key(row[ie], row[is], theirAds ? "ads" : row[ip] ?? "", row[iname] ?? "");
    const hit = index.get(k);
    let i = -1;
    if (typeof hit === "number") {
      if (!matched[hit]) i = hit;
    } else if (Array.isArray(hit)) i = hit.find((x) => !matched[x]) ?? -1;
    if (i < 0 && theirAds && hit !== void 0) {
      adsRepeats++;
      continue;
    }
    if (i < 0) {
      onlyTheirs++;
      t.add("Row only in MFTECmd", `entry ${row[ie]}-${row[is]} parent ${row[ip]} "${clip(row[iname] ?? "")}"`);
      continue;
    }
    matched[i] = 1;
    compareFields(fields, row, (c) => m.cell(i, c), `entry ${row[ie]}-${row[is]} "${clip(row[iname] ?? "")}"`, t);
  }
  let onlyOurs = 0;
  for (let i = 0; i < m.count; i++) {
    if (matched[i]) continue;
    onlyOurs++;
    t.add(`Row only in ForensicChef${m.cell(i, "note") ? ` (${m.cell(i, "note").replace(/entry \d+/, "entry N")})` : ""}`, `entry ${m.cell(i, "entry")}-${m.cell(i, "seq")} parent ${m.cell(i, "parentEntry")} "${clip(m.cell(i, "name"))}"${m.cell(i, "note") ? ` (${m.cell(i, "note")})` : ""}`);
  }
  lines.push(`- MFTECmd rows: ${theirs.toLocaleString("en-US")}; matched ${(theirs - onlyTheirs - adsRepeats).toLocaleString("en-US")}; ADS rows MFTECmd repeats for each extra hard link ${adsRepeats.toLocaleString("en-US")}; only in MFTECmd ${onlyTheirs.toLocaleString("en-US")}; only in ForensicChef ${onlyOurs.toLocaleString("en-US")}`, `- Total time ${((Date.now() - t0) / 1e3).toFixed(1)} s`, "");
  t.write(lines);
  return m;
}
async function compareI30(i30Path, csvPath, lines) {
  const f = nodeFile(i30Path);
  const bytes = await f.read();
  f.close();
  const res = parseI30(bytes, 4096);
  const tbl = i30Table("i30", "$I30", res);
  lines.push("## $I30", "", `- File: \`${i30Path}\`; ForensicChef: ${res.blocks} blocks, ${res.entries.length} entries (${res.entries.filter((e) => e.fromSlack).length} from slack)`);
  const key = (e, s, n, slack) => `${e}|${s}|${n.toLowerCase()}|${bool(slack)}`;
  const index = /* @__PURE__ */ new Map();
  for (let i = 0; i < tbl.count; i++) {
    const k = key(tbl.cell(i, "entry"), tbl.cell(i, "seq"), tbl.cell(i, "name"), tbl.cell(i, "slack"));
    index.set(k, [...index.get(k) ?? [], i]);
  }
  const matched = new Uint8Array(tbl.count);
  const t = new Tally();
  let header;
  let ie = -1, is = -1, iname = -1, islack = -1;
  let fields = [];
  let theirs = 0;
  for await (const row of csvRows(csvPath)) {
    if (!header) {
      header = row;
      ie = colIndex(header, ["MftEntry", "SelfMftEntry", "EntryNumber"]);
      is = colIndex(header, ["MftSequence", "SelfMftSequence", "SequenceNumber"]);
      iname = colIndex(header, ["FileName", "Name"]);
      islack = colIndex(header, ["FromSlack", "IsSlack"]);
      const map = [
        [["ParentMftEntry", "ParentEntryNumber"], "parentEntry", num],
        [["ParentMftSequence", "ParentSequenceNumber"], "parentSeq", num],
        [["NameType"], "nameType", nameType],
        [["Flags"], "flags", flags],
        [["CreatedOn", "Created"], "c", time],
        [["ContentModifiedOn", "LastModified", "Modified"], "m", time],
        [["RecordModifiedOn", "LastRecordChange", "RecordChanged"], "r", time],
        [["LastAccessedOn", "LastAccess", "Accessed"], "a", time],
        [["PhysicalSize", "AllocatedSize"], "alloc", num],
        [["LogicalSize", "RealSize"], "real", num]
      ];
      fields = map.map(([names, ours, norm]) => ({ name: names[0], i: colIndex(header, names), ours, norm }));
      lines.push(`- MFTECmd columns: ${header.join(", ")}`);
      continue;
    }
    if (row.length < 3) continue;
    theirs++;
    const k = key(row[ie], row[is], row[iname] ?? "", islack >= 0 ? row[islack] : "no");
    const i = (index.get(k) ?? []).find((x) => !matched[x]) ?? -1;
    if (i < 0) {
      t.add("Row only in MFTECmd", `entry ${row[ie]}-${row[is]} "${clip(row[iname] ?? "")}" slack ${islack >= 0 ? row[islack] : "?"}`);
      continue;
    }
    matched[i] = 1;
    compareFields(fields, row, (c) => tbl.cell(i, c), `entry ${row[ie]}-${row[is]} "${clip(row[iname] ?? "")}"`, t);
  }
  for (let i = 0; i < tbl.count; i++) if (!matched[i]) t.add("Row only in ForensicChef", `entry ${tbl.cell(i, "entry")}-${tbl.cell(i, "seq")} "${clip(tbl.cell(i, "name"))}" slack ${tbl.cell(i, "slack")} at ${tbl.cell(i, "offset")}`);
  lines.push(`- MFTECmd rows: ${theirs}`, "");
  t.write(lines);
}
async function compareBoot(bootPath, csvPath, lines) {
  const f = nodeFile(bootPath);
  const b = parseBootSector(await f.readRange(0, 512));
  f.close();
  lines.push("## $Boot", "");
  let header;
  let row;
  for await (const r of csvRows(csvPath)) {
    if (!header) header = r;
    else if (r.length > 2) {
      row = r;
      break;
    }
  }
  if (!header || !row) {
    lines.push("MFTECmd CSV has no data row.", "");
    return;
  }
  const theirs = (names) => {
    const i = colIndex(header, names);
    return i < 0 ? void 0 : row[i];
  };
  const checks = [
    ["Bytes per sector", ["BytesPerSector"], String(b.bytesPerSector ?? ""), num],
    ["Cluster size", ["ClusterSize"], String(b.clusterSize ?? ""), num],
    ["Total sectors", ["TotalSectors"], String(b.totalSectors ?? ""), num],
    ["$MFT cluster", ["MftClusterBlockNumber"], String(b.mftCluster ?? ""), num],
    ["File record size", ["MftEntrySize"], String(b.mftRecordSize ?? ""), num],
    ["Index record size", ["IndexEntrySize"], String(b.indexRecordSize ?? ""), num],
    ["Volume serial (MFTECmd shows the stored bytes, ForensicChef the number)", ["VolumeSerialNumber"], b.serial ?? "", serialNorm],
    ["Volume serial, 32-bit", ["VolumeSerialNumber32"], b.serial32 ?? "", serialNorm]
  ];
  lines.push("| Field | MFTECmd | ForensicChef | Same |", "|---|---|---|---|");
  for (const [label, names, ours, norm] of checks) {
    const t = theirs(names);
    lines.push(`| ${label} | ${t ?? "(no column)"} | ${ours} | ${t === void 0 ? "" : norm(t) === norm(ours) ? "yes" : "**NO**"} |`);
  }
  lines.push("", `MFTECmd columns: ${header.join(", ")}`, "", "All ForensicChef boot fields:", "");
  for (const x of b.fields) lines.push(`- 0x${x.offset.toString(16).toUpperCase()} ${x.name}: ${x.value} (${x.raw})`);
  lines.push("");
}
async function i30VsMft(i30Path, m, lines) {
  const f = nodeFile(i30Path);
  const bytes = await f.read();
  f.close();
  const res = parseI30(bytes, 4096);
  lines.push("## $I30 checked against $MFT", "", `- File: \`${i30Path}\`; ${res.blocks} INDX blocks (${res.badFixups} failed the update sequence check), ${res.entries.length} entries, ${res.entries.filter((e) => e.fromSlack).length} from slack`, "- Each entry is looked up in $MFT by entry number and name. Times in an index entry are a copy Windows updates less often, so they are listed, not judged.", "");
  lines.push("| Offset | Slack | Entry-seq | Name | In $MFT | $MFT seq / in use | Parent (index \u2192 $MFT) | Index created | $MFT FN created |", "|---|---|---|---|---|---|---|---|---|");
  for (const e of res.entries) {
    const rows = e.file.entry < m.records ? m.rowsOf(e.file.entry) : [];
    const lc = e.fn.name.toLowerCase();
    const hit = rows.find((i) => m.cell(i, "name").toLowerCase() === lc || m.cell(i, "nameType").toLowerCase().endsWith(`(dos name ${lc})`));
    const seq = e.file.entry < m.records ? m.cell(rows[0] ?? -1, "seq") : "";
    lines.push(`| 0x${e.offset.toString(16).toUpperCase()} | ${e.fromSlack ? "yes" : "no"} | ${e.file.entry}-${e.file.seq} | ${e.fn.name.replace(/\|/g, "\\|")} | ${hit !== void 0 ? "name found" : "name not found"} | ${hit !== void 0 ? `${m.cell(hit, "seq")} / ${m.cell(hit, "inUse")}` : seq} | ${e.fn.parent.entry}-${e.fn.parent.seq} \u2192 ${hit !== void 0 ? `${m.cell(hit, "parentEntry")}-${m.cell(hit, "parentSeq")}` : ""} | ${i30Table("x", "x", { blocks: 0, badFixups: 0, entries: [e] }).cell(0, "c")} | ${hit !== void 0 ? m.cell(hit, "fn0") : ""} |`);
  }
  lines.push("");
}
async function dumpEntries(mftPath, m, entries, lines) {
  const f = nodeFile(mftPath);
  const rs = m.recordSize;
  lines.push("## Record dump", "");
  for (const e of entries) {
    const recs = [e, ...[...m.baseOf].filter(([, b]) => b === e).map(([x]) => x)];
    for (const r of recs) {
      const raw = await f.readRange(r * rs, rs);
      const rec = parseFileRecord(raw);
      if (!rec) {
        lines.push(`- entry ${r}: not a FILE record`);
        continue;
      }
      lines.push(`- entry ${r}${r !== e ? ` (extension of ${e})` : ""}: seq ${rec.seq}, flags ${rec.flags}, links ${rec.links}, base ${rec.base.entry}-${rec.base.seq}, fixups ${rec.fixupOk ? "ok" : "FAILED"}`);
      for (const a of rec.attrs) lines.push(`  - ${attrName(a.type)}${a.name ? ` "${a.name}"` : ""} ${a.nonResident ? `non-resident VCN ${a.startVcn}-${a.lastVcn} real ${a.realSize} alloc ${a.allocatedSize}` : `resident ${a.valueLength} bytes`}`);
      lines.push(`  - ForensicChef rows: ${m.rowsOf(e).map((i) => `"${m.cell(i, "name")}" size ${m.cell(i, "size")} links ${m.cell(i, "links")}`).join("; ")}`);
    }
  }
  f.close();
  lines.push("");
}
async function main() {
  const out = opt("out");
  if (!out) {
    console.error("Missing --out <report.md>");
    process.exit(2);
  }
  const lines = ["# ForensicChef NTFS readers vs MFTECmd", "", `Run ${(/* @__PURE__ */ new Date()).toISOString()} (UTC). Evidence opened read-only; hashes below are taken before and after.`, ""];
  const evidence = ["mft", "i30", "boot"].map((k) => opt(k)).filter((x) => !!x);
  const before = /* @__PURE__ */ new Map();
  for (const p of evidence) before.set(p, await sha256Of(p));
  if (opt("boot") && opt("boot-csv")) await compareBoot(opt("boot"), opt("boot-csv"), lines);
  if (opt("i30") && opt("i30-csv")) await compareI30(opt("i30"), opt("i30-csv"), lines);
  if (opt("mft") && opt("mft-csv")) {
    const m = await compareMft(opt("mft"), opt("mft-csv"), lines);
    if (opt("i30") && !opt("i30-csv")) await i30VsMft(opt("i30"), m, lines);
    if (opt("dump")) await dumpEntries(opt("mft"), m, opt("dump").split(",").map(Number), lines);
  }
  lines.push("## Evidence hashes", "", "| File | SHA-256 before | After |", "|---|---|---|");
  for (const p of evidence) {
    const after = await sha256Of(p);
    lines.push(`| \`${p}\` | ${before.get(p)} | ${after === before.get(p) ? "same" : `**CHANGED** ${after}`} |`);
  }
  writeFileSync(out, lines.join("\n") + "\n");
  console.log(`Report written to ${out}`);
}
main().catch((e) => {
  console.error(e);
  process.exit(1);
});
