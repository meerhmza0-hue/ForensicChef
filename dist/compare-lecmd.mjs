// tools/compare-lecmd.ts
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { createHash } from "node:crypto";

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
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) ov.setUint32(i * 4, h[i], false);
  return out;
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
var BIG_FILE = 64 * 1024 * 1024;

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

// src/plugins/lnk/cfb.ts
var CFB_SIGNATURE = [208, 207, 17, 224, 161, 177, 26, 225];
var FREESECT = 4294967295;
var MAXREGSECT = 4294967290;
var NOSTREAM = 4294967295;
function isCfb(b) {
  return b.length >= 8 && CFB_SIGNATURE.every((x, i) => b[i] === x);
}
function parseCfb(bytes) {
  if (bytes.length === 0) throw new Error("Empty file (0 bytes)");
  if (!isCfb(bytes)) throw new Error("Not an OLE compound file (signature D0 CF 11 E0 A1 B1 1A E1 missing)");
  if (bytes.length < 512) throw new Error(`Too short for a compound file header (${bytes.length} bytes)`);
  const r = new ByteReader(bytes);
  const warnings = [];
  const majorVersion = r.u16(26);
  const sectorShift = r.u16(30);
  const miniShift = r.u16(32);
  if (sectorShift !== 9 && sectorShift !== 12) throw new Error(`Unsupported sector size 2^${sectorShift}`);
  const sectorSize = 1 << sectorShift;
  const miniSectorSize = 1 << miniShift;
  const nFat = r.u32(44);
  const dirStart = r.u32(48);
  const cutoff = r.u32(56);
  const miniFatStart = r.u32(60);
  const nMiniFat = r.u32(64);
  let difatSector = r.u32(68);
  const nDifat = r.u32(72);
  const sectorCount = Math.floor((bytes.length - sectorSize) / sectorSize) + ((bytes.length - sectorSize) % sectorSize ? 1 : 0);
  const sectorBytes = (n) => r.slice((n + 1) * sectorSize, sectorSize);
  const fatSectors = [];
  for (let i = 0; i < 109; i++) {
    const s = r.u32(76 + i * 4);
    if (s <= MAXREGSECT) fatSectors.push(s);
  }
  const seenDifat = /* @__PURE__ */ new Set();
  for (let n = 0; n < nDifat && difatSector <= MAXREGSECT; n++) {
    if (seenDifat.has(difatSector) || difatSector >= sectorCount) {
      warnings.push(`DIFAT chain is broken at sector ${difatSector}`);
      break;
    }
    seenDifat.add(difatSector);
    const sb = new ByteReader(sectorBytes(difatSector));
    const per = sectorSize / 4 - 1;
    for (let i = 0; i < per; i++) {
      const s = sb.u32(i * 4);
      if (s <= MAXREGSECT) fatSectors.push(s);
    }
    difatSector = sb.u32(per * 4);
  }
  if (fatSectors.length > nFat) fatSectors.length = nFat;
  if (fatSectors.length < nFat) warnings.push(`Header says ${nFat} FAT sectors, found ${fatSectors.length}`);
  const fat = [];
  for (const s of fatSectors) {
    const sb = new ByteReader(sectorBytes(s));
    for (let i = 0; i + 4 <= sb.length; i += 4) fat.push(sb.u32(i));
  }
  const chain = (start, table, limit, what) => {
    const out = [];
    const seen2 = /* @__PURE__ */ new Set();
    let s = start;
    while (s <= MAXREGSECT) {
      if (seen2.has(s)) {
        warnings.push(`${what}: sector chain loops at ${s}`);
        break;
      }
      if (s >= limit || s >= table.length) {
        warnings.push(`${what}: sector ${s} is out of range`);
        break;
      }
      seen2.add(s);
      out.push(s);
      s = table[s];
    }
    if (s === FREESECT) warnings.push(`${what}: sector chain ends on a free sector`);
    return out;
  };
  const readBig = (start, what) => {
    const secs = chain(start, fat, sectorCount, what);
    const out = new Uint8Array(secs.length * sectorSize);
    secs.forEach((s, i) => out.set(sectorBytes(s), i * sectorSize));
    return out;
  };
  const dir2 = readBig(dirStart, "Directory");
  const dr = new ByteReader(dir2);
  const entries = [];
  for (let o = 0, sid = 0; o + 128 <= dir2.length; o += 128, sid++) {
    const nameLen = dr.u16(o + 64);
    const type = dr.u8(o + 66);
    const name = nameLen >= 2 && nameLen <= 64 ? utf16(dr.slice(o, nameLen - 2)) : "";
    const sizeLo = dr.u32(o + 120);
    const sizeHi = dr.u32(o + 124);
    entries.push({
      sid,
      name,
      type,
      left: dr.u32(o + 68),
      right: dr.u32(o + 72),
      child: dr.u32(o + 76),
      start: dr.u32(o + 116),
      // Version 3 files: the high 32 bits may hold junk and must be ignored (MS-CFB 2.6.3).
      size: majorVersion === 3 ? sizeLo : sizeHi * 2 ** 32 + sizeLo
    });
  }
  const root = entries[0];
  if (!root || root.type !== 5) throw new Error("Compound file has no root entry");
  const miniStream = root.start <= MAXREGSECT ? readBig(root.start, "Mini stream") : new Uint8Array(0);
  const miniFat = [];
  if (nMiniFat && miniFatStart <= MAXREGSECT) {
    const mf = new ByteReader(readBig(miniFatStart, "Mini FAT"));
    for (let i = 0; i + 4 <= mf.length; i += 4) miniFat.push(mf.u32(i));
  }
  const streams = /* @__PURE__ */ new Map();
  const seen = /* @__PURE__ */ new Set();
  const walk2 = (sid) => {
    const stack = [sid];
    while (stack.length) {
      const s = stack.pop();
      if (s === NOSTREAM || s >= entries.length || seen.has(s)) continue;
      seen.add(s);
      const e = entries[s];
      if (e.type === 2) streams.set(e.name, e);
      stack.push(e.left, e.right);
    }
  };
  walk2(root.child);
  const read = (e) => {
    if (e.size === 0) return new Uint8Array(0);
    let data;
    if (e.size < cutoff) {
      const secs = chain(e.start, miniFat, Math.ceil(miniStream.length / miniSectorSize), `Stream ${e.name}`);
      data = new Uint8Array(secs.length * miniSectorSize);
      secs.forEach((s, i) => data.set(miniStream.subarray(s * miniSectorSize, (s + 1) * miniSectorSize), i * miniSectorSize));
    } else {
      data = readBig(e.start, `Stream ${e.name}`);
    }
    if (data.length < e.size) warnings.push(`Stream ${e.name}: only ${data.length} of ${e.size} bytes could be read`);
    return data.subarray(0, Math.min(e.size, data.length));
  };
  return { majorVersion, sectorSize, miniSectorSize, entries, streams, warnings, read };
}

// src/plugins/lnk/propstore.ts
var STRING_NAMED = "{D5CDD505-2E9C-101B-9397-08002B2CF9AE}";
var NAMES = {
  "{B725F130-47EF-101A-A5F1-02608C9EEBAC}/2": "System.ItemFolderNameDisplay",
  "{B725F130-47EF-101A-A5F1-02608C9EEBAC}/4": "System.ItemTypeText",
  "{B725F130-47EF-101A-A5F1-02608C9EEBAC}/10": "System.ItemNameDisplay",
  "{B725F130-47EF-101A-A5F1-02608C9EEBAC}/12": "System.Size",
  "{B725F130-47EF-101A-A5F1-02608C9EEBAC}/13": "System.FileAttributes",
  "{B725F130-47EF-101A-A5F1-02608C9EEBAC}/14": "System.DateModified",
  "{B725F130-47EF-101A-A5F1-02608C9EEBAC}/15": "System.DateCreated",
  "{B725F130-47EF-101A-A5F1-02608C9EEBAC}/16": "System.DateAccessed",
  "{28636AA6-953D-11D2-B5D6-00C04FD918D0}/30": "System.ParsingPath",
  "{B9B4B3FC-2B51-4A42-B5D8-324146AFCF25}/2": "System.Link.TargetParsingPath",
  "{9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3}/5": "System.AppUserModel.ID",
  "{446D16B1-8DAD-4870-A748-402EA43D788C}/100": "System.ThumbnailCacheId",
  "{446D16B1-8DAD-4870-A748-402EA43D788C}/104": "System.VolumeId",
  "{41CF5AE0-F75A-4806-BD87-59C7D9248EB9}/100": "System.FileName",
  "{E3E0584C-B788-4A5A-BB20-7F5A44C9ACDD}/6": "System.ItemFolderPathDisplay",
  "{E3E0584C-B788-4A5A-BB20-7F5A44C9ACDD}/7": "System.ItemPathDisplay",
  "{F29F85E0-4FF9-1068-AB91-08002B27B3D9}/2": "System.Title",
  "{F29F85E0-4FF9-1068-AB91-08002B27B3D9}/4": "System.Author"
};
var VT = {
  0: "VT_EMPTY",
  1: "VT_NULL",
  2: "VT_I2",
  3: "VT_I4",
  4: "VT_R4",
  5: "VT_R8",
  6: "VT_CY",
  7: "VT_DATE",
  8: "VT_BSTR",
  10: "VT_ERROR",
  11: "VT_BOOL",
  16: "VT_I1",
  17: "VT_UI1",
  18: "VT_UI2",
  19: "VT_UI4",
  20: "VT_I8",
  21: "VT_UI8",
  22: "VT_INT",
  23: "VT_UINT",
  30: "VT_LPSTR",
  31: "VT_LPWSTR",
  64: "VT_FILETIME",
  65: "VT_BLOB",
  66: "VT_STREAM",
  67: "VT_STORAGE",
  68: "VT_STREAMED_OBJECT",
  69: "VT_STORED_OBJECT",
  70: "VT_BLOB_OBJECT",
  71: "VT_CF",
  72: "VT_CLSID"
};
function vtName(t) {
  const base2 = VT[t & 4095] ?? "VT_?";
  const pre = t & 4096 ? "VT_VECTOR|" : t & 8192 ? "VT_ARRAY|" : "";
  return `${pre}${base2} (0x${t.toString(16).toUpperCase().padStart(4, "0")})`;
}
function scalar(r, o, end, t) {
  const need = (n) => o + n <= end;
  switch (t) {
    case 0:
    case 1:
      return { text: "", used: 0 };
    case 2:
      return need(2) ? { text: String(r.u16(o) << 16 >> 16), used: 2 } : void 0;
    case 18:
      return need(2) ? { text: String(r.u16(o)), used: 2 } : void 0;
    case 11:
      return need(2) ? { text: r.u16(o) ? "True" : "False", used: 2 } : void 0;
    case 16:
      return need(1) ? { text: String(r.u8(o) << 24 >> 24), used: 1 } : void 0;
    case 17:
      return need(1) ? { text: String(r.u8(o)), used: 1 } : void 0;
    case 3:
    case 22:
    case 10:
      return need(4) ? { text: String(r.i32(o)), used: 4 } : void 0;
    case 19:
    case 23:
      return need(4) ? { text: String(r.u32(o)), used: 4 } : void 0;
    case 4:
      return need(4) ? { text: String(new DataView(r.bytes.buffer, r.bytes.byteOffset + o, 4).getFloat32(0, true)), used: 4 } : void 0;
    case 5:
    case 7:
      return need(8) ? { text: String(new DataView(r.bytes.buffer, r.bytes.byteOffset + o, 8).getFloat64(0, true)), used: 8 } : void 0;
    case 20:
      return need(8) ? { text: String(new DataView(r.bytes.buffer, r.bytes.byteOffset + o, 8).getBigInt64(0, true)), used: 8 } : void 0;
    case 21:
    case 6:
      return need(8) ? { text: String(r.u64(o)), used: 8 } : void 0;
    case 64:
      return need(8) ? { text: filetimeToString(r.u64(o)), used: 8, utc: true } : void 0;
    case 72:
      return need(16) ? { text: guidAt(r.bytes, o), used: 16 } : void 0;
    case 31: {
      if (!need(4)) return void 0;
      const n = r.u32(o);
      const bytes = n * 2;
      if (o + 4 + bytes > end) return void 0;
      const used = 4 + bytes + (4 - bytes % 4) % 4;
      return { text: utf16z(r.slice(o + 4, bytes)), used: Math.min(used, end - o) };
    }
    case 8:
    case 30: {
      if (!need(4)) return void 0;
      const n = r.u32(o);
      if (o + 4 + n > end) return void 0;
      const raw = r.slice(o + 4, n);
      const z = raw.indexOf(0);
      const used = 4 + n + (4 - n % 4) % 4;
      return { text: latin1(z >= 0 ? raw.subarray(0, z) : raw), used: Math.min(used, end - o) };
    }
    case 65:
    case 70: {
      if (!need(4)) return void 0;
      const n = r.u32(o);
      if (o + 4 + n > end) return void 0;
      return { text: `${n} bytes: ${hex(r.slice(o + 4, n), 64)}`, used: 4 + n };
    }
    default:
      return void 0;
  }
}
function typedValue(r, o, end) {
  if (o + 4 > end) return { vtype: "", value: "" };
  const t = r.u16(o);
  const base2 = t & 4095;
  const raw = () => hex(r.slice(o + 4, end - o - 4), 64);
  if (t & 4096) {
    if (o + 8 > end) return { vtype: vtName(t), value: raw() };
    const n = r.u32(o + 4);
    const parts = [];
    let p = o + 8;
    for (let i = 0; i < n && i < 1e3; i++) {
      const s2 = scalar(r, p, end, base2);
      if (!s2) return { vtype: vtName(t), value: `${parts.join("; ")} [could not read item ${i + 1}: ${raw()}]` };
      parts.push(s2.text);
      p += s2.used;
    }
    return { vtype: vtName(t), value: parts.join("; "), utc: base2 === 64 || void 0 };
  }
  const s = scalar(r, o + 4, end, base2);
  if (!s) return { vtype: vtName(t), value: `raw: ${raw()}` };
  return { vtype: vtName(t), value: s.text, utc: s.utc };
}
function parsePropStore(bytes, start = 0, end = bytes.length) {
  const r = new ByteReader(bytes);
  const props = [];
  const warnings = [];
  let o = start;
  end = Math.min(end, bytes.length);
  while (o + 4 <= end) {
    const size = r.u32(o);
    if (size === 0) break;
    if (size < 24 || o + size > end) {
      warnings.push(`Property storage at offset ${o} has a size (${size}) that does not fit`);
      break;
    }
    if (r.ascii(o + 4, 4) !== "1SPS") {
      warnings.push(`Property storage at offset ${o} has no 1SPS signature`);
      break;
    }
    const fmtid = guidAt(bytes, o + 8);
    const sEnd = o + size;
    let p = o + 24;
    while (p + 4 <= sEnd) {
      const vsize = r.u32(p);
      if (vsize === 0) break;
      if (vsize < 9 || p + vsize > sEnd) {
        warnings.push(`Property value at offset ${p} has a size (${vsize}) that does not fit`);
        break;
      }
      const vEnd = p + vsize;
      let id;
      let valAt;
      if (fmtid === STRING_NAMED) {
        const nameSize = r.u32(p + 4);
        id = utf16z(r.slice(p + 9, nameSize));
        valAt = p + 9 + nameSize;
      } else {
        id = String(r.u32(p + 4));
        valAt = p + 9;
      }
      const tv = typedValue(r, valAt, vEnd);
      props.push({ fmtid, id, name: fmtid === STRING_NAMED ? id : NAMES[`${fmtid}/${id}`] ?? "", ...tv });
      p = vEnd;
    }
    o = sEnd;
  }
  return { props, warnings };
}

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
function knownFolder(guid2) {
  return ROOT_GUIDS[guid2.replace(/[{}]/g, "").toUpperCase()] || `{${guid2.replace(/[{}]/g, "")}}`;
}

// src/plugins/lnk/controlpanel.ts
var CP_CATEGORIES = {
  0: "All Control Panel Items",
  1: "Appearance and Personalization",
  2: "Hardware and Sound",
  3: "Network and Internet",
  5: "System and Security",
  6: "Clock, Language, and Region",
  7: "Ease of Access",
  8: "Programs",
  9: "User Accounts"
};
var ITEMS = [
  ["BB64F8A7-BEE7-4E1A-AB8D-7D8273F7FDB6", "Action Center"],
  ["D20EA4E1-3957-11D2-A40B-0C5020524153", "Administrative Tools"],
  ["9C60DE1E-E5FC-40F4-A487-460851A8D915", "AutoPlay"],
  ["0142E4D0-FB7A-11DC-BA4A-000FFE7AB428", "Biometric Devices"],
  ["D9EF8727-CAC2-4E60-809E-86F80A666C91", "BitLocker Drive Encryption"],
  ["B2C761C6-29BC-4F19-9251-E6195265BAF1", "Color Management"],
  ["1206F5F1-0569-412C-8FEC-3204630DFB70", "Credential Manager"],
  ["E2E7934B-DCE5-43C4-9576-7FE4F75E7480", "Date and Time"],
  ["17CD9488-1228-4B2F-88CE-4298E93E0966", "Default Programs"],
  ["74246BFC-4C96-11D0-ABEF-0020AF6B0B7A", "Device Manager"],
  ["A8A91A66-3A7D-4424-8D24-04E180695C7A", "Devices and Printers"],
  ["C555438B-3C23-4769-A71F-B6D3D9B6053A", "Display"],
  ["D555645E-D4F8-4C29-A827-D93C859C4F2A", "Ease of Access Center"],
  ["96AE8D84-A250-4520-95A5-A47A7E3C548B", "Family Safety"],
  ["F6B6E965-E9B2-444B-9286-10C9152EDBC5", "File History"],
  ["6DFD7C5C-2451-11D3-A299-00C04F8EF6AF", "Folder Options"],
  ["93412589-74D4-4E4E-AD0E-E0CB621440FD", "Fonts"],
  ["67CA7650-96E6-4FDD-BB43-A8E774F73A57", "HomeGroup"],
  ["87D66A43-7B11-4A28-9811-C86EE395ACF7", "Indexing Options"],
  ["A0275511-0E86-4ECA-97C2-ECD8F1221D08", "Infrared"],
  ["A3DD4F92-658A-410F-84FD-6FBBBEF2FFFE", "Internet Options"],
  ["A304259D-52B8-4526-8B1A-A1D6CECC8243", "iSCSI Initiator"],
  ["0D2A3442-5181-4E3A-9BD4-83BD10AF3D76", "iSNS Server"],
  ["725BE8F7-668E-4C7B-8F90-46BDB0936430", "Keyboard"],
  ["E9950154-C418-419E-A90A-20C5287AE24B", "Location Settings"],
  ["6C8EEC18-8D75-41B2-A177-8831D59D2D50", "Mouse"],
  ["AB3BE6AA-7561-4838-AB77-ACF8427DF426", "MPIOConfiguration"],
  ["8E908FC9-BECC-40F6-915B-F4CA0E70D03D", "Network and Sharing Center"],
  ["05D7B0F4-2121-4EFF-BF6B-ED3F69B894D9", "Notification Area Icons"],
  ["F82DF8F7-8B9F-442E-A48C-818EA735FF9B", "Pen and Touch"],
  ["ED834ED6-4B5A-4BFE-8F11-A626DCB6A921", "Personalization"],
  ["40419485-C444-4567-851A-2DD7BFA1684D", "Phone and Modem"],
  ["025A5937-A6BE-4686-A844-36FE4BEC8B6D", "Power Options"],
  ["7B81BE6A-CE2B-4676-A29E-EB907A5126C5", "Programs and Features"],
  ["9FE63AFD-59CF-4419-9775-ABCC3849F861", "Recovery"],
  ["62D8ED13-C9D0-4CE8-A914-47DD628FB1B0", "Region"],
  ["241D7C96-F8BF-4F85-B01F-E2B043341A4B", "RemoteApp and Desktop Connections"],
  ["F2DDFC82-8F12-4CDD-B7DC-D4FE1425AA4D", "Sound"],
  ["58E3C745-D971-4081-9034-86E34B30836A", "Speech Recognition"],
  ["F942C606-0914-47AB-BE56-1321B8035096", "Storage Spaces"],
  ["9C73F5E5-7AE7-4E32-A8E8-8D23B85255BF", "Sync Center"],
  ["BB06C0E4-D293-4F75-8A90-CB05B6477EEE", "System"],
  ["80F3F1D5-FECA-45F3-BC32-752C152E456E", "Tablet PC Settings"],
  ["0DF44EAA-FF21-4412-828E-260A8728E7F1", "Taskbar and Navigation"],
  ["C58C4893-3BE0-4B45-ABB5-A63E4B8C8651", "Troubleshooting"],
  ["BAA884F4-3432-48B8-AA72-9BF20EEF31D5", "TSAppInstall"],
  ["60632754-C523-4B62-B45C-4172DA012619", "User Accounts"],
  ["BE122A0E-4503-11DA-8BDE-F66BAD1E3F3A", "Windows Anytime Upgrade"],
  ["D8559EB9-20C0-410E-BEDA-7ED416AECC2A", "Windows Defender"],
  ["4026492F-2F69-46B8-B9BF-5654FC07E423", "Windows Firewall"],
  ["5EA4F148-308C-46D7-98A9-49041B1DD468", "Windows Mobility Center"],
  ["8E0C279D-0BD1-43C3-9EBD-31C3DC5B8A77", "Windows To Go"],
  ["36EEF7DB-88AD-4E81-AD49-0E313F0C35F8", "Windows Update"],
  ["ECDB0924-4208-451E-8EE0-373C0956DE16", "Work Folders"],
  // Deprecated names from the same page that have their own GUID.
  ["7A979262-40CE-46FF-AEEE-7884AC3B6136", "Add Hardware"],
  ["B98A2BEA-7D42-4558-8BD1-832F41BAC6FD", "Backup and Restore Center"],
  ["78CB147A-98EA-4AA6-B0DF-C8681F69341C", "Windows CardSpace"],
  ["37EFD44D-EF8D-41B1-940D-96973A50E9E0", "Desktop Gadgets"],
  ["3E7EFB4C-FAF1-453D-89EB-56026875EF90", "Windows Marketplace"],
  ["BF782CC9-5A52-4A17-806C-2A894FFEEAC5", "Language"],
  ["5224F545-A443-4859-BA23-7B5A95BDC8EF", "People Near Me"],
  ["78F3955E-3B90-4184-BD14-5397C15F1EFC", "Performance Information and Tools"],
  ["2227A280-3AEA-1069-A2DE-08002B30309D", "Printers"],
  ["FCFEECAE-EE1B-4849-AE50-685DCF7717EC", "Problem Reports and Solutions"],
  ["087DA31B-0DD3-4537-8E23-64A18591F88B", "Security Center"],
  ["CB1B7F8C-C50A-4176-B604-9E24DEE8D4D1", "Welcome Center"],
  ["E95A4861-D57A-4BE1-AD0F-35267E261739", "Windows SideShow"]
];
var BY_GUID = new Map(ITEMS.map(([g, n]) => [g, n]));
function controlPanelItem(guid2) {
  return BY_GUID.get(guid2.replace(/[{}]/g, "").toUpperCase()) ?? "";
}

// src/plugins/lnk/shellitems.ts
function itemProps(item) {
  for (let o = 4; o + 8 <= item.length; o++) {
    if (item[o + 4] !== 49 || item[o + 5] !== 83 || item[o + 6] !== 80 || item[o + 7] !== 83) continue;
    const ps = parsePropStore(item, o, item.length);
    return ps.props.length ? ps.props : void 0;
  }
  return void 0;
}
function propertyView(base2, item, sig) {
  base2.kind = "Users property view";
  base2.fields.push(["Signature", `0x${sig.toString(16).toUpperCase().padStart(8, "0")}`]);
  const props = itemProps(item);
  if (props) {
    base2.props = props;
    base2.name = props.find((p) => p.name === "System.ItemNameDisplay")?.value ?? "";
    for (const p of props) base2.fields.push([`${p.name || `${p.fmtid} / ${p.id}`}${p.utc && p.value ? " (UTC)" : ""}`, p.value]);
  }
  return base2;
}
function fatDateTime(v) {
  if (!v) return "";
  const date = v & 65535;
  const time = v >>> 16;
  const day = date & 31;
  const month = date >> 5 & 15;
  const year = 1980 + (date >> 9);
  const sec2 = (time & 31) * 2;
  const min = time >> 5 & 63;
  const hour = time >> 11;
  const p = (n, w = 2) => String(n).padStart(w, "0");
  return `${p(year, 4)}-${p(month)}-${p(day)} ${p(hour)}:${p(min)}:${p(sec2)}`;
}
function asciiZ(b) {
  const z = b.indexOf(0);
  return latin1(z >= 0 ? b.subarray(0, z) : b);
}
var ATTR = [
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
  // Further FILE_ATTRIBUTE_* constants from Microsoft's file attribute list.
  [32768, "IntegrityStream"],
  [65536, "Virtual"],
  [131072, "NoScrubData"],
  [262144, "RecallOnOpen"],
  [524288, "Pinned"],
  [1048576, "Unpinned"],
  [4194304, "RecallOnDataAccess"]
];
function attrText(v) {
  if (!v) return "";
  const names = ATTR.filter(([b]) => v & b).map(([, n]) => n);
  return `${names.join(", ") || "(none known)"} (0x${v.toString(16).toUpperCase().padStart(8, "0")})`;
}
function beef0004(item) {
  const r = new ByteReader(item);
  for (let i = 4; i + 8 <= item.length; i += 2) {
    if (r.u32(i) !== 3203334148) continue;
    const s = i - 4;
    const size = r.u16(s);
    const version = r.u16(s + 2);
    if (size < 20 || s + size > item.length) return void 0;
    const out = { version, created: fatDateTime(r.u32(s + 8)), accessed: fatDateTime(r.u32(s + 12)), longName: "" };
    let o = 18;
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
  return void 0;
}
function decode(item, index, offset) {
  const r = new ByteReader(item);
  const type = item.length > 2 ? item[2] : 0;
  const cls = type & 112;
  const base2 = { index, offset, size: item.length, type, kind: "", name: "", fields: [], bytes: item };
  const f = base2.fields;
  if (type === 31 && item.length >= 10 && r.u32(6) === 597942229) return propertyView(base2, item, 597942229);
  if (type === 1 && item.length >= 12 && r.u32(4) === 970858884) {
    base2.kind = "Control panel category";
    const n = r.u32(8);
    base2.name = CP_CATEGORIES[n] ?? `Category ${n}`;
    f.push(["Signature", "0x39DE2184"], ["Category number", String(n)]);
    if (CP_CATEGORIES[n]) f.push(["Category name (Microsoft, Windows 7 and later)", CP_CATEGORIES[n]]);
    return base2;
  }
  if (type === 0 && item.length >= 10 && r.u32(6) === 269752705) return propertyView(base2, item, 269752705);
  if (type === 31 && item.length >= 17 && item[12] === 47 && /^[A-Za-z]:\\$/.test(latin1(item.subarray(13, 16)))) {
    base2.kind = "Root folder (drive)";
    base2.name = latin1(item.subarray(13, 15));
    f.push(["Drive", latin1(item.subarray(13, 16))]);
    return base2;
  }
  if (type === 31 && item.length >= 20) {
    const g = guidAt(item, 4);
    base2.kind = "Root folder";
    base2.name = knownFolder(g);
    f.push(["Sort index", `0x${item[3].toString(16).toUpperCase().padStart(2, "0")}`], ["Folder GUID", g]);
    return base2;
  }
  if (cls === 32) {
    base2.kind = "Volume";
    const letter = asciiZ(item.subarray(3, Math.min(item.length, 23)));
    if (/^[A-Za-z]:\\?$/.test(letter)) {
      base2.name = letter.endsWith("\\") ? letter.slice(0, -1) : letter;
      f.push(["Drive", letter]);
    } else if (item.length >= 20) {
      const g = guidAt(item, 4);
      base2.name = knownFolder(g);
      f.push(["GUID", g]);
    }
    return base2;
  }
  if (cls === 48) {
    base2.kind = type & 1 ? "Folder" : type & 2 ? "File" : "File entry";
    if (item.length >= 14) {
      const size = r.u32(4);
      const mod = fatDateTime(r.u32(8));
      const attr = r.u16(12);
      const short = type & 4 ? utf16z(item.subarray(14)) : asciiZ(item.subarray(14));
      f.push(["Short name", short]);
      if (size) f.push(["Size", String(size)]);
      if (mod) f.push(["Modified (FAT, no time zone)", mod]);
      if (attr) f.push(["Attributes", attrText(attr)]);
      const ext2 = beef0004(item);
      base2.name = ext2?.longName || short;
      if (ext2) {
        f.push(["Extension block version", String(ext2.version)]);
        if (ext2.longName) f.push(["Long name", ext2.longName]);
        if (ext2.created) f.push(["Created (FAT, no time zone)", ext2.created]);
        if (ext2.accessed) f.push(["Accessed (FAT, no time zone)", ext2.accessed]);
        if (ext2.mftEntry !== void 0 && (ext2.mftEntry || ext2.mftSeq)) {
          base2.mftEntry = ext2.mftEntry;
          base2.mftSeq = ext2.mftSeq;
          f.push(["MFT entry", String(ext2.mftEntry)], ["MFT sequence", String(ext2.mftSeq)]);
        }
      }
    }
    return base2;
  }
  if (cls === 64) {
    base2.kind = "Network location";
    base2.name = asciiZ(item.subarray(Math.min(item.length, 5)));
    f.push(["Location", base2.name]);
    return base2;
  }
  if (type === 97) {
    base2.kind = "URI";
    const flags = item.length >= 4 ? item[3] : 0;
    const dataSize = item.length >= 6 ? r.u16(4) : 0;
    const at = dataSize ? 6 + dataSize : 8;
    const uri = at < item.length ? flags & 128 ? utf16z(item.subarray(at)) : asciiZ(item.subarray(at)) : "";
    base2.name = uri;
    if (uri) f.push(["URI", uri]);
    return base2;
  }
  if (type === 113 && item.length >= 30) {
    base2.kind = "Control panel";
    const g = guidAt(item, 14);
    const cp = controlPanelItem(g);
    base2.name = cp || knownFolder(g);
    f.push(["GUID", g]);
    if (cp) f.push(["Item name (Microsoft)", cp]);
    return base2;
  }
  if (type === 116 && item.length >= 24 && latin1(item.subarray(6, 10)) === "CFSF") {
    base2.kind = "Delegate item";
    const short = asciiZ(item.subarray(24));
    const mod = fatDateTime(r.u32(18));
    const attr = r.u16(22);
    f.push(["Signature", "CFSF"]);
    if (short) f.push(["Short name", short]);
    if (mod) f.push(["Modified (FAT, no time zone)", mod]);
    if (attr) f.push(["Attributes", attrText(attr)]);
    const ext2 = beef0004(item);
    base2.name = ext2?.longName || short;
    pushExt(base2, ext2);
    return base2;
  }
  const ext = beef0004(item);
  base2.kind = `Shell item 0x${type.toString(16).toUpperCase().padStart(2, "0")}`;
  base2.name = ext?.longName ?? "";
  pushExt(base2, ext);
  return base2;
}
function pushExt(base2, ext) {
  if (!ext) return;
  const f = base2.fields;
  f.push(["Extension block version", String(ext.version)]);
  if (ext.longName) f.push(["Long name", ext.longName]);
  if (ext.created) f.push(["Created (FAT, no time zone)", ext.created]);
  if (ext.accessed) f.push(["Accessed (FAT, no time zone)", ext.accessed]);
  if (ext.mftEntry !== void 0 && (ext.mftEntry || ext.mftSeq)) {
    base2.mftEntry = ext.mftEntry;
    base2.mftSeq = ext.mftSeq;
    f.push(["MFT entry", String(ext.mftEntry)], ["MFT sequence", String(ext.mftSeq)]);
  }
}
function parseIdList(list) {
  const r = new ByteReader(list);
  const items = [];
  const warnings = [];
  let o = 0;
  while (o + 2 <= list.length) {
    const size = r.u16(o);
    if (size === 0) break;
    if (size < 3 || o + size > list.length) {
      warnings.push(`Shell item at offset ${o} has a size (${size}) that does not fit`);
      break;
    }
    items.push(decode(list.subarray(o, o + size), items.length, o));
    o += size;
  }
  return { items, warnings };
}
function idListPath(items) {
  const names = [];
  for (let i = 0; i < items.length; i++) {
    const p = items[i];
    if (p.name === "This PC" && i + 1 < items.length) continue;
    names.push(p.name || `[${p.kind}]`);
  }
  return names.join("\\").replace(/^([A-Za-z]:)\\\\/, "$1\\");
}

// src/plugins/lnk/lnk.ts
var LNK_HEADER = [76, 0, 0, 0, 1, 20, 2, 0, 0, 0, 0, 0, 192, 0, 0, 0, 0, 0, 0, 70];
function isLnk(b) {
  return b.length >= 20 && LNK_HEADER.every((x, i) => b[i] === x);
}
var FLAG_NAMES = [
  "HasLinkTargetIDList",
  "HasLinkInfo",
  "HasName",
  "HasRelativePath",
  "HasWorkingDir",
  "HasArguments",
  "HasIconLocation",
  "IsUnicode",
  "ForceNoLinkInfo",
  "HasExpString",
  "RunInSeparateProcess",
  "Unused1",
  "HasDarwinID",
  "RunAsUser",
  "HasExpIcon",
  "NoPidlAlias",
  "Unused2",
  "RunWithShimLayer",
  "ForceNoLinkTrack",
  "EnableTargetMetadata",
  "DisableLinkPathTracking",
  "DisableKnownFolderTracking",
  "DisableKnownFolderAlias",
  "AllowLinkToLink",
  "UnaliasOnSave",
  "PreferEnvironmentPath",
  "KeepLocalIDListForUNCTarget"
];
var DRIVE_TYPES = ["Unknown", "No root directory", "Removable", "Fixed", "Remote (network)", "CD-ROM", "RAM disk"];
var SHOW = /* @__PURE__ */ new Map([[1, "Normal"], [3, "Maximized"], [7, "Minimized (no activate)"]]);
var UUID_TO_FILETIME = 0x01b21dd213814000n - 116444736000000000n;
function uuidV1(b, o) {
  if (b.length < o + 16) return { time: "", mac: "" };
  const r = new ByteReader(b);
  const low = BigInt(r.u32(o));
  const mid = BigInt(r.u16(o + 4));
  const hiv = r.u16(o + 6);
  if (hiv >> 12 !== 1) return { time: "", mac: "" };
  const ts = BigInt(hiv & 4095) << 48n | mid << 32n | low;
  const ft = ts - UUID_TO_FILETIME;
  const mac = Array.from(b.subarray(o + 10, o + 16), (x) => x.toString(16).padStart(2, "0")).join(":");
  return { time: ft > 0n ? filetimeToString(ft) : "", mac };
}
function hotKeyText(v) {
  if (!v) return "";
  const low = v & 255;
  const high = v >> 8;
  let key = "";
  if (low >= 48 && low <= 90) key = String.fromCharCode(low);
  else if (low >= 112 && low <= 135) key = `F${low - 111}`;
  else if (low === 144) key = "NUM LOCK";
  else if (low === 145) key = "SCROLL LOCK";
  else key = `0x${low.toString(16)}`;
  const mods = [high & 1 ? "Shift" : "", high & 2 ? "Ctrl" : "", high & 4 ? "Alt" : ""].filter(Boolean);
  return [...mods, key].join("+");
}
var ansiDecoder = new TextDecoder("windows-1252");
function asciiZ2(b) {
  const z = b.indexOf(0);
  return ansiDecoder.decode(z >= 0 ? b.subarray(0, z) : b);
}
function parseLinkInfo(r, start, warnings) {
  const size = r.u32(start);
  if (size < 28 || start + size > r.length) {
    warnings.push(`LinkInfo size ${size} does not fit`);
    return void 0;
  }
  const li = new ByteReader(r.slice(start, size));
  const headerSize = li.u32(4);
  const flags = li.u32(8);
  const volOff = li.u32(12);
  const lbpOff = li.u32(16);
  const cnrlOff = li.u32(20);
  const cpsOff = li.u32(24);
  const lbpU = headerSize >= 36 ? li.u32(28) : 0;
  const cpsU = headerSize >= 36 ? li.u32(32) : 0;
  const out = { flags, driveType: "", driveSerial: "", volumeLabel: "", localBasePath: "", netName: "", deviceName: "", netProviderType: "", commonPathSuffix: "" };
  const strA = (o) => o && o < li.length ? asciiZ2(li.slice(o, li.length - o)) : "";
  const strU = (o) => o && o < li.length ? utf16z(li.slice(o, li.length - o)) : "";
  if (flags & 1 && volOff + 16 <= li.length) {
    const dt = li.u32(volOff + 4);
    out.driveType = DRIVE_TYPES[dt] ?? `Unknown (${dt})`;
    out.driveSerial = li.u32(volOff + 8).toString(16).toUpperCase().padStart(8, "0");
    const labOff = li.u32(volOff + 12);
    if (labOff === 20 && volOff + 20 <= li.length) out.volumeLabel = strU(volOff + li.u32(volOff + 16));
    else out.volumeLabel = strA(volOff + labOff);
    out.localBasePath = lbpU ? strU(lbpU) : strA(lbpOff);
  }
  if (flags & 2 && cnrlOff + 20 <= li.length) {
    const c = cnrlOff;
    const cflags = li.u32(c + 4);
    const netOff = li.u32(c + 8);
    const devOff = li.u32(c + 12);
    const prov = li.u32(c + 16);
    if (netOff > 20 && c + 28 <= li.length) {
      out.netName = strU(c + li.u32(c + 20));
      out.deviceName = cflags & 1 ? strU(c + li.u32(c + 24)) : "";
    } else {
      out.netName = strA(c + netOff);
      out.deviceName = cflags & 1 ? strA(c + devOff) : "";
    }
    if (cflags & 2) out.netProviderType = `0x${prov.toString(16).toUpperCase().padStart(8, "0")}`;
  }
  out.commonPathSuffix = cpsU ? strU(cpsU) : strA(cpsOff);
  return out;
}
var BLOCK_NAMES = {
  2684354561: "Environment variables",
  2684354562: "Console",
  2684354563: "Tracker",
  2684354564: "Console code page",
  2684354565: "Special folder",
  2684354566: "Darwin",
  2684354567: "Icon environment",
  2684354568: "Shim",
  2684354569: "Property store",
  2684354571: "Known folder",
  2684354572: "Vista and above ID list"
};
function parseLnk(bytes) {
  if (bytes.length === 0) throw new Error("Empty file (0 bytes)");
  if (!isLnk(bytes)) {
    if (bytes.every((x) => x === 0)) throw new Error("Every byte is zero, no shortcut data");
    throw new Error("Not a shortcut (header size 0x4C and LNK class ID missing)");
  }
  if (bytes.length < 76) throw new Error(`Too short for a shortcut header (${bytes.length} bytes)`);
  const r = new ByteReader(bytes);
  const warnings = [];
  const flags = r.u32(20);
  const out = {
    flags,
    flagNames: FLAG_NAMES.filter((_, i) => flags & 1 << i),
    attributes: r.u32(24),
    created: filetimeToString(r.u64(28)),
    accessed: filetimeToString(r.u64(36)),
    modified: filetimeToString(r.u64(44)),
    fileSize: r.u32(52),
    iconIndex: r.i32(56),
    showCommand: SHOW.get(r.u32(60)) ?? `Unknown (${r.u32(60)})`,
    hotKey: hotKeyText(r.u16(64)),
    idList: [],
    idListPath: "",
    name: "",
    relativePath: "",
    workingDir: "",
    arguments: "",
    iconLocation: "",
    extra: [],
    props: [],
    knownFolder: "",
    envPath: "",
    targetPath: "",
    warnings,
    length: 76
  };
  let o = 76;
  if (flags & 1) {
    if (o + 2 > r.length) {
      warnings.push("ID list size is past the end of the file");
      return finish(out, o);
    }
    const n = r.u16(o);
    if (o + 2 + n > r.length) {
      warnings.push(`ID list size ${n} runs past the end of the file`);
      return finish(out, r.length);
    }
    const parsed = parseIdList(r.slice(o + 2, n));
    out.idList = parsed.items;
    out.idListPath = idListPath(parsed.items);
    warnings.push(...parsed.warnings);
    o += 2 + n;
  }
  if (flags & 2) {
    if (o + 4 > r.length) {
      warnings.push("LinkInfo is past the end of the file");
      return finish(out, o);
    }
    out.linkInfo = parseLinkInfo(r, o, warnings);
    const sz = r.u32(o);
    if (!out.linkInfo) return finish(out, o);
    o += sz;
  }
  const unicode = !!(flags & 128);
  const keys = [[4, "name"], [8, "relativePath"], [16, "workingDir"], [32, "arguments"], [64, "iconLocation"]];
  for (const [bit, key] of keys) {
    if (!(flags & bit)) continue;
    if (o + 2 > r.length) {
      warnings.push(`String ${key} is past the end of the file`);
      return finish(out, o);
    }
    const n = r.u16(o);
    const bytesLen = unicode ? n * 2 : n;
    if (o + 2 + bytesLen > r.length) {
      warnings.push(`String ${key} (${n} characters) runs past the end of the file`);
      return finish(out, r.length);
    }
    out[key] = unicode ? utf16(r.slice(o + 2, bytesLen)) : ansiDecoder.decode(r.slice(o + 2, bytesLen));
    o += 2 + bytesLen;
  }
  while (o + 4 <= r.length) {
    const size = r.u32(o);
    if (size < 4) {
      o += 4;
      break;
    }
    if (size < 8 || o + size > r.length) {
      warnings.push(`Extra data block at offset ${o} has a size (${size}) that does not fit`);
      break;
    }
    const sig = r.u32(o + 4);
    const blk = r.slice(o, size);
    const br = new ByteReader(blk);
    const block = { signature: sig, name: BLOCK_NAMES[sig] ?? "Unknown block", offset: o, size, fields: [] };
    const f = block.fields;
    switch (sig) {
      case 2684354561:
      case 2684354566:
      case 2684354567: {
        const a = asciiZ2(br.slice(8, 260));
        const u = size >= 788 ? utf16z(br.slice(268, 520)) : "";
        f.push(["Target (ANSI)", a], ["Target (Unicode)", u]);
        if (sig === 2684354561) out.envPath = u || a;
        break;
      }
      case 2684354563: {
        if (size >= 96) {
          const fd = uuidV1(blk, 48);
          const bfd = uuidV1(blk, 80);
          const t = {
            machineId: asciiZ2(br.slice(16, 16)),
            volumeDroid: guidAt(blk, 32),
            fileDroid: guidAt(blk, 48),
            birthVolumeDroid: guidAt(blk, 64),
            birthFileDroid: guidAt(blk, 80),
            fileDroidTime: fd.time,
            fileDroidMac: fd.mac,
            birthFileDroidTime: bfd.time,
            birthFileDroidMac: bfd.mac
          };
          out.tracker = t;
          f.push(["Machine ID", t.machineId], ["Volume droid", t.volumeDroid], ["File droid", t.fileDroid], ["Birth volume droid", t.birthVolumeDroid], ["Birth file droid", t.birthFileDroid]);
        }
        break;
      }
      case 2684354564:
        if (size >= 12) f.push(["Code page", String(br.u32(8))]);
        break;
      case 2684354565:
        if (size >= 16) f.push(["Special folder ID", String(br.u32(8))], ["Offset", String(br.u32(12))]);
        break;
      case 2684354568:
        f.push(["Layer name", utf16z(br.slice(8, size - 8))]);
        break;
      case 2684354569: {
        const ps = parsePropStore(blk, 8, size);
        out.props.push(...ps.props);
        warnings.push(...ps.warnings);
        f.push(["Properties", String(ps.props.length)]);
        break;
      }
      case 2684354571:
        if (size >= 28) {
          out.knownFolder = guidAt(blk, 8);
          f.push(["Known folder", out.knownFolder], ["Offset", String(br.u32(24))]);
        }
        break;
      case 2684354572: {
        const items = parseIdList(br.slice(8, size - 8)).items;
        f.push(["Items", String(items.length)], ["Path", idListPath(items)]);
        break;
      }
      case 2684354562:
        f.push(["Bytes", hex(blk, 64)]);
        break;
      default:
        f.push(["Bytes", hex(blk, 64)]);
    }
    out.extra.push(block);
    o += size;
  }
  return finish(out, o);
}
function finish(out, end) {
  out.length = end;
  const li = out.linkInfo;
  const net = li?.netName ? `${li.netName}${li.commonPathSuffix ? `\\${li.commonPathSuffix}` : ""}` : "";
  out.targetPath = li?.localBasePath ? li.localBasePath + (li.commonPathSuffix ?? "") : net || out.idListPath || out.envPath;
  return out;
}

// src/plugins/lnk/jumplist.ts
function f32(r, o) {
  return new DataView(r.bytes.buffer, r.bytes.byteOffset + o, 4).getFloat32(0, true);
}
function parseDestList(bytes) {
  if (bytes.length < 32) throw new Error(`DestList is ${bytes.length} bytes, too short for its header`);
  const r = new ByteReader(bytes);
  const header = {
    version: r.u32(0),
    entries: r.u32(4),
    pinned: r.u32(8),
    unknownFloat: f32(r, 12),
    lastEntryNumber: r.u32(16),
    lastRevision: r.u32(24)
  };
  const v = header.version;
  const warnings = [];
  if (![1, 2, 3, 4, 6].includes(v)) warnings.push(`DestList version ${v} has not been seen before; read with the version ${v < 2 ? 1 : "2 and later"} layout`);
  const entries = [];
  const fixed = v >= 2 ? 130 : 114;
  let o = 32;
  while (o < bytes.length) {
    if (o + fixed > bytes.length) {
      warnings.push(`DestList entry at offset ${o} is cut short (${bytes.length - o} bytes left)`);
      break;
    }
    const pathChars = r.u16(o + fixed - 2);
    const pathEnd = o + fixed + pathChars * 2;
    if (pathEnd > bytes.length) {
      warnings.push(`DestList entry at offset ${o}: path of ${pathChars} characters runs past the end`);
      break;
    }
    const fd = uuidV1(bytes, o + 24);
    const e = {
      offset: o,
      checksum: hex(r.slice(o, 8)).replace(/ /g, ""),
      volumeDroid: guidAt(bytes, o + 8),
      fileDroid: guidAt(bytes, o + 24),
      birthVolumeDroid: guidAt(bytes, o + 40),
      birthFileDroid: guidAt(bytes, o + 56),
      fileDroidTime: fd.time,
      fileDroidMac: fd.mac,
      hostName: (() => {
        const b = r.slice(o + 72, 16);
        const z = b.indexOf(0);
        return latin1(z >= 0 ? b.subarray(0, z) : b);
      })(),
      entryNumber: r.u32(o + 88),
      streamName: r.u32(o + 88).toString(16),
      unknown92: r.u32(o + 92),
      unknownFloat96: f32(r, o + 96),
      lastUsed: filetimeToString(r.u64(o + 100)),
      pinStatus: r.i32(o + 108),
      path: utf16(r.slice(o + fixed, pathChars * 2)),
      props: [],
      trailingSize: 0
    };
    if (v >= 2) {
      e.unknown112 = r.u32(o + 112);
      e.accessCount = r.u32(o + 116);
      e.unknown120 = hex(r.slice(o + 120, 8)).replace(/ /g, "");
    }
    let next = pathEnd;
    if (v >= 2) {
      if (pathEnd + 4 > bytes.length) {
        warnings.push(`DestList entry at offset ${o}: the 4 bytes after the path are missing`);
        entries.push(e);
        break;
      }
      if (v >= 5) {
        const t = r.u32(pathEnd);
        if (pathEnd + 4 + t > bytes.length) {
          warnings.push(`DestList entry at offset ${o}: trailing data of ${t} bytes runs past the end`);
          entries.push(e);
          break;
        }
        e.trailingSize = t;
        if (t) {
          const ps = parsePropStore(bytes, pathEnd + 4, pathEnd + 4 + t);
          e.props = ps.props;
          warnings.push(...ps.warnings.map((w) => `Entry ${e.entryNumber}: ${w}`));
        }
        next = pathEnd + 4 + t;
      } else next = pathEnd + 4;
    }
    entries.push(e);
    o = next;
  }
  if (entries.length !== header.entries) warnings.push(`Header says ${header.entries} entries, ${entries.length} were read`);
  return { header, entries, warnings };
}
function parseAutomatic(bytes) {
  const out = { cfbWarnings: [], entries: [], streams: [], lnks: /* @__PURE__ */ new Map(), orphanStreams: [], missingStreams: [], storeProps: [], warnings: [], empty: "" };
  if (bytes.length === 0) {
    out.empty = "Empty (0 bytes)";
    return out;
  }
  const cfb = parseCfb(bytes);
  out.cfbWarnings = cfb.warnings;
  for (const [name, e] of cfb.streams) out.streams.push({ name, size: e.size });
  out.streams.sort((a, b) => a.name.localeCompare(b.name, "en", { numeric: true }));
  const dl = cfb.streams.get("DestList");
  if (!dl) out.empty = cfb.streams.size ? "No DestList stream" : "Empty jump list (no streams)";
  else if (dl.size === 0) out.empty = "Empty jump list (DestList is 0 bytes)";
  else {
    try {
      const d = parseDestList(cfb.read(dl));
      out.header = d.header;
      out.entries = d.entries;
      out.warnings.push(...d.warnings);
    } catch (err) {
      out.warnings.push(err instanceof Error ? err.message : String(err));
    }
  }
  const store = cfb.streams.get("DestListPropertyStore");
  if (store && store.size > 4) {
    const b = cfb.read(store);
    const ps = parsePropStore(b, 4);
    out.storeProps = ps.props;
    out.warnings.push(...ps.warnings.map((w) => `DestListPropertyStore: ${w}`));
  }
  for (const [name, e] of cfb.streams) {
    if (name === "DestList" || name === "DestListPropertyStore") continue;
    const b = cfb.read(e);
    let lnk;
    let error;
    try {
      lnk = parseLnk(b);
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
    out.lnks.set(name, { bytes: b, lnk, error });
  }
  const used = new Set(out.entries.map((e) => e.streamName));
  out.orphanStreams = [...out.lnks.keys()].filter((n) => !used.has(n)).sort();
  out.missingStreams = out.entries.filter((e) => !out.lnks.has(e.streamName)).map((e) => e.entryNumber);
  return out;
}
var LNK_CLSID = "{00021401-0000-0000-C000-000000000046}";
var FOOTER = 3133143979;
var KNOWN_CATEGORY = { 1: "Frequent", 2: "Recent" };
function parseCustom(bytes) {
  const out = { version: 0, categories: [], entries: [], warnings: [], empty: "" };
  if (bytes.length === 0) {
    out.empty = "Empty (0 bytes)";
    return out;
  }
  if (bytes.every((x) => x === 0)) {
    out.empty = "Every byte is zero, no data";
    return out;
  }
  if (bytes.length < 12) throw new Error(`Too short for a CustomDestinations header (${bytes.length} bytes)`);
  const r = new ByteReader(bytes);
  out.version = r.u32(0);
  if (out.version !== 2) throw new Error(`Not a CustomDestinations file (version ${out.version}, expected 2; starts with "${latin1(r.slice(0, 8)).replace(/[^\x20-\x7e]/g, ".")}")`);
  const nCat = r.u32(4);
  let o = 12;
  for (let c = 0; c < nCat; c++) {
    if (o + 4 > bytes.length) {
      out.warnings.push(`Category ${c + 1} of ${nCat} is past the end of the file`);
      break;
    }
    const type = r.u32(o);
    o += 4;
    let label = "";
    let count = 0;
    if (type === 0) {
      const n = r.u16(o);
      label = utf16(r.slice(o + 2, n * 2));
      o += 2 + n * 2;
      count = r.u32(o);
      o += 4;
    } else if (type === 1) {
      const id = r.i32(o);
      label = `Known category: ${KNOWN_CATEGORY[id] ?? `id ${id}`}`;
      o += 4;
    } else if (type === 2) {
      label = "Tasks";
      count = r.u32(o);
      o += 4;
    } else {
      out.warnings.push(`Category ${c + 1} has unknown type ${type} at offset ${o - 4}; stopped reading`);
      break;
    }
    if (type === 0) label = `Custom: ${label}`;
    let read = 0;
    for (let i = 0; i < count; i++) {
      if (o + 16 > bytes.length) {
        out.warnings.push(`${label}: entry ${i + 1} is past the end`);
        break;
      }
      const clsid = guidAt(bytes, o);
      if (clsid !== LNK_CLSID) {
        out.warnings.push(`${label}: entry ${i + 1} at offset ${o} has class ID ${clsid}, not a shortcut; stopped reading this category`);
        break;
      }
      const start = o + 16;
      const rest = bytes.subarray(start);
      const entry = { category: label, categoryType: type, index: i, offset: start, bytes: rest };
      if (!isLnk(rest)) {
        entry.error = "No shortcut header after the class ID";
        out.entries.push(entry);
        break;
      }
      try {
        entry.lnk = parseLnk(rest);
        entry.bytes = rest.subarray(0, entry.lnk.length);
        o = start + entry.lnk.length;
      } catch (err) {
        entry.error = err instanceof Error ? err.message : String(err);
        out.entries.push(entry);
        break;
      }
      out.entries.push(entry);
      read++;
    }
    out.categories.push({ type, label, entries: read });
    if (o + 4 <= bytes.length && r.u32(o) === FOOTER) o += 4;
    else out.warnings.push(`${label}: footer signature 0xBABFFBAB not found at offset ${o}`);
  }
  if (o < bytes.length) out.warnings.push(`${bytes.length - o} bytes after the last category were not read`);
  return out;
}

// src/plugins/lnk/index.ts
var LnkArtifact = class {
  constructor(id, title, subtitle, sources, files2, rows) {
    this.id = id;
    this.title = title;
    this.subtitle = subtitle;
    this.sources = sources;
    this.files = files2;
    this.rows = rows;
  }
  pluginId = "lnk";
  category = "LNK and Jump Lists";
  roots() {
    return [];
  }
  findNode() {
    return void 0;
  }
  pathTo() {
    return [];
  }
  bookmarks() {
    return [];
  }
  search() {
    return [];
  }
  status() {
    return [];
  }
};
function fileKind(f) {
  const n = f.name;
  if (/\.lnk$/i.test(n)) return "lnk";
  if (/\.automaticDestinations-ms$/i.test(n)) return "auto";
  if (/\.customDestinations-ms(~RF[0-9a-f]+\.TMP)?$/i.test(n)) return "custom";
  const segs = f.path.split(/[\\/]/);
  if (/\.temp$/i.test(n) && segs.length > 1 && /^CustomDestinations$/i.test(segs[segs.length - 2])) return "custom";
  return void 0;
}
function lnkFiles(files2) {
  return files2.filter((f) => fileKind(f));
}
function appIdOf(name) {
  const m = /^([0-9a-f]+)\.(automatic|custom)Destinations-ms/i.exec(name);
  return m ? m[1].toLowerCase() : "";
}
var msg = (e) => e instanceof Error ? e.message : String(e);
var lnkPlugin = {
  id: "lnk",
  name: "LNK and Jump Lists",
  description: "Target paths, volume details and times from shortcut files and jump lists.",
  route: "lnk",
  layout: "lnk",
  card: {
    title: "LNK and Jump Lists",
    summary: "Target paths, volume details and times from shortcut files and jump lists.",
    icon: ["M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1", "M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"],
    tone: "red",
    accepts: ["*.lnk", "*.automaticDestinations-ms", "*.customDestinations-ms", "Recent folder"]
  },
  async claim(files2) {
    const got = lnkFiles(files2);
    if (!got.length) return [];
    return [{ pluginId: "lnk", primary: got[0], related: got.slice(1), kind: "Shortcuts and jump lists" }];
  },
  async open(claim2, ctx) {
    const all = [claim2.primary, ...claim2.related].sort((a, b) => a.path.localeCompare(b.path));
    const sources = [];
    const files2 = [];
    const rows = [];
    const total = all.reduce((s, f) => s + f.size, 0) || 1;
    let done = 0;
    for (let n = 0; n < all.length; n++) {
      const f = all[n];
      const kind = fileKind(f);
      if (n % 25 === 0) await ctx.progress?.(`Reading ${f.name} (${n + 1} of ${all.length})\u2026`, done / total * 0.95);
      const bytes = await f.read();
      const sha2562 = await ctx.hash(bytes);
      sources.push({ file: f, role: kind === "lnk" ? "Shortcut" : kind === "auto" ? "Automatic jump list" : "Custom jump list", sha256AtLoad: sha2562 });
      const jf = { idx: files2.length, file: f, sha256: sha2562, kind, appId: appIdOf(f.name), rows: [] };
      files2.push(jf);
      const add = (r) => {
        const row = { ...r, id: rows.length, fileIdx: jf.idx };
        rows.push(row);
        jf.rows.push(row.id);
      };
      if (kind === "lnk") {
        let lnk;
        let error;
        try {
          lnk = parseLnk(bytes);
        } catch (e) {
          error = msg(e);
        }
        if (bytes.length === 0) jf.empty = "Empty (0 bytes)";
        else if (bytes.every((x) => x === 0)) jf.empty = "Every byte is zero, no data";
        else if (error) jf.error = error;
        add({ source: ".lnk", lnk, error: jf.empty ?? error, bytes });
      } else if (kind === "auto") {
        try {
          const a = parseAutomatic(bytes);
          jf.auto = a;
          if (a.empty) jf.empty = a.empty;
          const byStream = new Map(a.entries.map((e) => [e.streamName, e]));
          for (const e of a.entries) {
            const s = a.lnks.get(e.streamName);
            add({ source: "Automatic", dest: e, streamName: e.streamName, lnk: s?.lnk, error: s ? s.error : `No stream "${e.streamName}" for this DestList entry`, bytes: s?.bytes ?? new Uint8Array(0) });
          }
          for (const name of a.orphanStreams) {
            const s = a.lnks.get(name);
            if (!byStream.has(name)) add({ source: "Automatic", streamName: name, lnk: s.lnk, error: s.error, bytes: s.bytes });
          }
        } catch (e) {
          if (bytes.length && bytes.every((x) => x === 0)) jf.empty = "Every byte is zero, no data";
          else jf.error = msg(e);
        }
      } else {
        try {
          const c = parseCustom(bytes);
          jf.custom = c;
          if (c.empty) jf.empty = c.empty;
          for (const e of c.entries) add({ source: "Custom", category: e.category, lnk: e.lnk, error: e.error, bytes: e.bytes });
        } catch (e) {
          jf.error = msg(e);
        }
      }
      done += f.size;
    }
    const nl = files2.filter((x) => x.kind === "lnk").length;
    const nj = files2.length - nl;
    const title = all.length === 1 ? claim2.primary.name : `${nl} shortcut${nl === 1 ? "" : "s"}, ${nj} jump list${nj === 1 ? "" : "s"}`;
    return new LnkArtifact(ctx.newId("lnk"), title, "", sources, files2, rows);
  }
};

// tools/compare-lecmd.ts
var args = process.argv.slice(2);
var opt = (k) => {
  const i = args.indexOf(`--${k}`);
  return i >= 0 ? args[i + 1] : void 0;
};
var dir = opt("dir");
var outPath = opt("out") ?? "lnk-compare.md";
var lines = [];
var log = (s = "") => {
  lines.push(s);
  console.log(s);
};
function parseCsv(text) {
  const rows = [];
  let row = [];
  let cell = "";
  let q = false;
  const t = text.replace(/^\uFEFF/, "");
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (q) {
      if (c === '"') {
        if (t[i + 1] === '"') {
          cell += '"';
          i++;
        } else q = false;
      } else cell += c;
    } else if (c === '"') q = true;
    else if (c === ",") {
      row.push(cell);
      cell = "";
    } else if (c === "\n") {
      row.push(cell.replace(/\r$/, ""));
      rows.push(row);
      row = [];
      cell = "";
    } else cell += c;
  }
  if (cell || row.length) {
    row.push(cell);
    rows.push(row);
  }
  const [head, ...body] = rows;
  return body.filter((r) => r.length > 1).map((r) => Object.fromEntries(head.map((h, i) => [h, r[i] ?? ""])));
}
function walk(d) {
  const out = [];
  for (const n of readdirSync(d)) {
    const p = join(d, n);
    const st = statSync(p);
    if (st.isDirectory()) out.push(...walk(p));
    else if (st.isFile()) out.push(p);
  }
  return out;
}
var sha = (b) => createHash("sha256").update(b).digest("hex");
var base = (p) => p.split(/[\\/]/).pop();
var paths = walk(dir).sort();
var before = new Map(paths.map((p) => [p, sha(readFileSync(p))]));
var top = dir.split(/[\\/]/).filter(Boolean).pop();
var files = paths.map((p) => fromBytes(base(p), new Uint8Array(readFileSync(p)), [top, ...relative(dir, p).split(sep)].join("/")));
var [claim] = await lnkPlugin.claim(files);
var art = await lnkPlugin.open(claim, context);
var BLOCK = {
  Tracker: "TrackerDataBaseBlock",
  "Property store": "PropertyStoreDataBlock",
  "Environment variables": "EnvironmentVariableDataBlock",
  "Icon environment": "IconEnvironmentDataBlock",
  "Known folder": "KnownFolderDataBlock",
  "Special folder": "SpecialFolderDataBlock",
  Console: "ConsoleDataBlock",
  "Console code page": "ConsoleFEDataBlock",
  Darwin: "DarwinDataBlock",
  Shim: "ShimDataBlock",
  "Vista and above ID list": "VistaAndAboveIDListDataBlock"
};
var FLAG_ALIAS = { HasLinkTargetIDList: "HasTargetIdList" };
var ATTRS = [[1, "Readonly"], [2, "Hidden"], [4, "System"], [16, "Directory"], [32, "Archive"], [64, "Device"], [128, "Normal"], [256, "Temporary"], [512, "SparseFile"], [1024, "ReparsePoint"], [2048, "Compressed"], [4096, "Offline"], [8192, "NotContentIndexed"], [16384, "Encrypted"]];
var DRIVE = { Fixed: "Fixed storage media (Hard drive)", Removable: "Removable storage media (Floppy, USB)", "CD-ROM": "Optical disc (CD-ROM, DVD, BD)", "Remote (network)": "Remote storage", "RAM disk": "Ram disk", Unknown: "Unknown", "No root directory": "No root directory" };
var set = (s) => s.split(",").map((x) => x.trim()).filter(Boolean).sort().join(", ");
var hexN = (n) => n === void 0 ? "" : `0x${n.toString(16).toUpperCase()}`;
var guid = (g) => g.replace(/[{}]/g, "").toLowerCase();
var sec = (s) => s.slice(0, 19);
var lnkFields = [
  ["TargetCreated", (l) => l.created, (t) => t],
  ["TargetModified", (l) => l.modified, (t) => t],
  ["TargetAccessed", (l) => l.accessed, (t) => t],
  ["FileSize", (l) => String(l.fileSize), (t) => t],
  ["RelativePath", (l) => l.relativePath, (t) => t],
  ["WorkingDirectory", (l) => l.workingDir, (t) => t],
  ["Arguments", (l) => l.arguments, (t) => t],
  ["FileAttributes", (l) => l.attributes ? ATTRS.filter(([b]) => l.attributes & b).map(([, n]) => `FileAttribute${n}`).sort().join(", ") : "0", set],
  // When a value has bits outside the .NET FileAttributes names, EZ writes the number.
  ["FileAttributes (as number)", (l) => String(l.attributes), (t) => t],
  ["HeaderFlags", (l) => l.flagNames.map((f) => FLAG_ALIAS[f] ?? f).sort().join(", "), set],
  ["DriveType", (l) => l.linkInfo?.driveType ? DRIVE[l.linkInfo.driveType] ?? l.linkInfo.driveType : "(None)", (t) => t],
  ["VolumeSerialNumber", (l) => l.linkInfo?.driveSerial ?? "", (t) => t],
  ["VolumeLabel", (l) => l.linkInfo?.volumeLabel ?? "", (t) => t],
  ["LocalPath", (l) => l.linkInfo?.localBasePath ?? "", (t) => t],
  ["CommonPath", (l) => l.linkInfo?.commonPathSuffix ?? "", (t) => t],
  ["NetworkPath", (l) => l.linkInfo?.netName ?? "", (t) => t],
  // LECmd reports the MFT entry of the last shell item (the target) only.
  ["TargetMFTEntryNumber", (l) => hexN(l.idList.at(-1)?.mftEntry), (t) => t],
  ["TargetMFTSequenceNumber", (l) => hexN(l.idList.at(-1)?.mftSeq), (t) => t],
  ["MachineID", (l) => l.tracker?.machineId ?? "", (t) => t],
  ["MachineMACAddress", (l) => l.tracker?.fileDroidMac ?? "", (t) => t],
  ["TrackerCreatedOn", (l) => l.tracker?.fileDroidTime ?? "", (t) => t],
  ["ExtraBlocksPresent", (l) => l.extra.map((b) => BLOCK[b.name] ?? b.name).sort().join(", "), set],
  ["TargetIDAbsolutePath", (l) => l.idListPath, (t) => t]
];
var tallies = /* @__PURE__ */ new Map();
var ZERO_GUID = "00000000-0000-0000-0000-000000000000";
function explain(field, ours, theirs) {
  if (/MFT(Entry|Sequence)Number/.test(field) && (ours === "" && theirs === "0x0" || ours === "0x0" && theirs === "")) return "No MFT value in the last shell item: EZ writes 0x0 or empty, we leave it empty";
  if (theirs === "1601-01-01 00:00:00.0000000" && ours === "") return "FILETIME is zero: EZ writes 1601-01-01, we leave it empty";
  if (theirs === "" && ours === ZERO_GUID) return "Droid is all zero: EZ leaves it empty, we show the zero GUID as stored";
  if (/^(CreationTime|TrackerCreatedOn|MacAddress|MachineMACAddress)/.test(field) && ours === "" && theirs) return "Droid is not a version 1 UUID, so it holds no time or MAC: EZ decodes it anyway (years like 3991), we leave it empty";
  if (field === "Path" && theirs.startsWith(`${ours} ==> `)) return 'EZ appends a resolved name after " ==> "; we show the stored path';
  if (field === "EntryName (category)" && theirs === "" && ours) return "EZ leaves EntryName empty for the whole file; the category name is stored in the file (UTF-16 after the category type)";
  if (field === "TargetIDAbsolutePath") {
    const t = theirs.replace(/^My Computer\\/, "").replace(/^([A-Za-z]:)\\\\/, "$1\\").split("\\");
    const o = ours.split("\\");
    if (t.length === o.length && t.every((x, i) => x === o[i] || x.startsWith("@") || i === 0 && !/^[A-Za-z]:$/.test(x)))
      return 'Same items; naming differs: EZ adds "My Computer\\", shows some folders by their resource string (@shell32.dll,...) where we show the stored long name, names root folders differently (e.g. "Search Folder" for a users property view), and doubles the backslash after a drive held in a root item';
  }
  return void 0;
}
function check(group, field, ours, theirs, where) {
  const key = `${group}|${field}`;
  const t = tallies.get(key) ?? { same: 0, explained: 0, diff: 0, examples: [], reasons: /* @__PURE__ */ new Map() };
  tallies.set(key, t);
  const o = /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(theirs) && /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{7}$/.test(ours) ? sec(ours) : ours;
  if (o === theirs || field === "FileSize" && ours === "0" && theirs === "") {
    t.same++;
    return;
  }
  const why = explain(field, o, theirs);
  if (why) {
    t.explained++;
    const e = t.reasons.get(why) ?? { n: 0, example: `${where}: ours "${o}" | theirs "${theirs}"` };
    e.n++;
    t.reasons.set(why, e);
    return;
  }
  t.diff++;
  if (t.examples.length < 8) t.examples.push(`${where}: ours "${o}" | theirs "${theirs}"`);
}
function checkLnk(group, l, r, where) {
  if (!l) {
    check(group, "parsed", "no", "yes", where);
    return;
  }
  for (const [col, get, norm] of lnkFields) {
    if (col === "FileAttributes (as number)") {
      if (/^\d+$/.test(r.FileAttributes ?? "")) check(group, col, get(l), r.FileAttributes, where);
      continue;
    }
    if (col === "FileAttributes" && /^\d+$/.test(r[col] ?? "")) continue;
    if (col in r) check(group, col, get(l), norm(r[col]), where);
  }
}
var lePath = opt("lecmd");
if (lePath) {
  const rows = parseCsv(readFileSync(lePath, "utf8"));
  const ours = new Map(art.rows.filter((r) => r.source === ".lnk").map((r) => [art.files[r.fileIdx].file.name, r]));
  let matched = 0;
  for (const r of rows) {
    const name = base(r.SourceFile);
    const o = ours.get(name);
    if (!o) {
      check("LECmd", "row found in ours", "missing", name, name);
      continue;
    }
    matched++;
    checkLnk("LECmd", o.lnk, r, name);
  }
  const theirs = new Set(rows.map((r) => base(r.SourceFile)));
  const onlyOurs = [...ours.entries()].filter(([n, r]) => r.lnk && !theirs.has(n)).map(([n]) => n);
  log(`## LECmd (.lnk files)

LECmd rows: ${rows.length}. Matched to ours: ${matched}. Parsed by us but not in LECmd's CSV: ${onlyOurs.length}${onlyOurs.length ? ` (${onlyOurs.join("; ")})` : ""}.`);
  log(`Not parsed by us (listed as no data): ${[...ours.values()].filter((r) => !r.lnk).map((r) => `${art.files[r.fileIdx].file.name} (${r.error})`).join("; ") || "none"}.
`);
}
var autoPath = opt("auto");
if (autoPath) {
  const rows = parseCsv(readFileSync(autoPath, "utf8"));
  const ours = /* @__PURE__ */ new Map();
  for (const r of art.rows) if (r.source === "Automatic" && r.dest) ours.set(`${art.files[r.fileIdx].appId}|${r.dest.entryNumber}`, r);
  let matched = 0;
  for (const r of rows) {
    const key = `${r.AppId.toLowerCase()}|${parseInt(r.EntryNumber, 16)}`;
    const o = ours.get(key);
    const where = `${r.AppId} #${r.EntryNumber}`;
    if (!o) {
      check("JLECmd auto", "row found in ours", "missing", key, where);
      continue;
    }
    matched++;
    const d = o.dest;
    const f = art.files[o.fileIdx];
    check("JLECmd auto", "DestListVersion", String(f.auto?.header?.version ?? ""), r.DestListVersion, where);
    check("JLECmd auto", "LastUsedEntryNumber", String(f.auto?.header?.lastEntryNumber ?? ""), r.LastUsedEntryNumber, where);
    check("JLECmd auto", "LastModified (DestList last used)", d.lastUsed, r.LastModified, where);
    check("JLECmd auto", "CreationTime (file droid time)", d.fileDroidTime, r.CreationTime, where);
    check("JLECmd auto", "Hostname", d.hostName, r.Hostname, where);
    check("JLECmd auto", "MacAddress", d.fileDroidMac, r.MacAddress, where);
    check("JLECmd auto", "Path", d.path, r.Path, where);
    check("JLECmd auto", "InteractionCount (access count)", String(d.accessCount ?? ""), r.InteractionCount, where);
    check("JLECmd auto", "PinStatus", d.pinStatus >= 0 ? "True" : "False", r.PinStatus, where);
    check("JLECmd auto", "FileDroid", guid(d.fileDroid), r.FileDroid, where);
    check("JLECmd auto", "FileBirthDroid", guid(d.birthFileDroid), r.FileBirthDroid, where);
    check("JLECmd auto", "VolumeDroid", guid(d.volumeDroid), r.VolumeDroid, where);
    check("JLECmd auto", "VolumeBirthDroid", guid(d.birthVolumeDroid), r.VolumeBirthDroid, where);
    checkLnk("JLECmd auto LNK", o.lnk, r, where);
  }
  log(`## JLECmd AutomaticDestinations

JLECmd rows: ${rows.length}. Matched to ours (AppID + entry number): ${matched}. Our DestList entries: ${ours.size}.
`);
}
var custPath = opt("custom");
if (custPath) {
  const rows = parseCsv(readFileSync(custPath, "utf8"));
  const byFile = /* @__PURE__ */ new Map();
  for (const r of rows) {
    const k = base(r.SourceFile);
    byFile.set(k, [...byFile.get(k) ?? [], r]);
  }
  let matched = 0;
  for (const [name, list] of byFile) {
    const f = art.files.find((x) => x.file.name === name);
    const ours = f ? f.rows.map((i) => art.rows[i]) : [];
    if (ours.length !== list.length) check("JLECmd custom", "shortcuts per file", String(ours.length), String(list.length), name);
    list.forEach((r, i) => {
      const o = ours[i];
      const where = `${name} #${i + 1}`;
      if (!o) return;
      matched++;
      const cat = (o.category ?? "").replace(/^Custom: /, "").replace(/^Tasks$/, "");
      check("JLECmd custom", "EntryName (category)", cat, r.EntryName, where);
      checkLnk("JLECmd custom LNK", o.lnk, r, where);
    });
  }
  const oursCount = art.rows.filter((r) => r.source === "Custom").length;
  log(`## JLECmd CustomDestinations

JLECmd rows: ${rows.length}. Matched to ours (file + order): ${matched}. Our custom-list shortcuts: ${oursCount}.
`);
}
log("## Field by field\n");
log("| Group | Field | Same | Same value, written differently | Different |");
log("|---|---|---:|---:|---:|");
for (const [k, t] of tallies) {
  const [g, f] = k.split("|");
  log(`| ${g} | ${f} | ${t.same} | ${t.explained} | ${t.diff} |`);
}
log("");
var reasons = /* @__PURE__ */ new Map();
for (const [k, t] of tallies) for (const [why, e] of t.reasons) {
  const x = reasons.get(why) ?? { n: 0, fields: [], example: e.example };
  x.n += e.n;
  x.fields.push(k.replace("|", ": "));
  reasons.set(why, x);
}
if (reasons.size) {
  log("## Same value, written differently\n");
  for (const [why, x] of reasons) log(`- ${why}. ${x.n} values (${x.fields.join("; ")}). Example: ${x.example}`);
  log("");
}
log("## Different\n");
var any = false;
for (const [k, t] of tallies) if (t.diff) {
  any = true;
  log(`### ${k.replace("|", ": ")}`);
  for (const e of t.examples) log(`- ${e}`);
  log("");
}
if (!any) log("None.\n");
var changed = paths.filter((p) => sha(readFileSync(p)) !== before.get(p));
log(`Files hashed before and after: ${paths.length}. Changed: ${changed.length}.`);
writeFileSync(outPath, lines.join("\n") + "\n");
