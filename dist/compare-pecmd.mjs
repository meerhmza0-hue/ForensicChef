// tools/compare-pecmd.ts
import { closeSync, existsSync, openSync, readdirSync, readFileSync, readSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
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

// src/plugins/prefetch/xpress.ts
var BLOCK = 65536;
var XpressError = class extends Error {
};
function xpressHuffmanDecompress(src, outSize) {
  const out = new Uint8Array(outSize);
  let op = 0;
  let ip = 0;
  const lens = new Uint8Array(512);
  const table = new Uint16Array(1 << 15);
  const r16 = (p) => p + 1 < src.length ? src[p] | src[p + 1] << 8 : p < src.length ? src[p] : 0;
  while (op < outSize) {
    if (ip + 256 > src.length) throw new XpressError(`Compressed data ends early (needed a Huffman table at byte ${ip}, data is ${src.length} bytes)`);
    for (let i = 0; i < 256; i++) {
      lens[2 * i] = src[ip + i] & 15;
      lens[2 * i + 1] = src[ip + i] >> 4;
    }
    buildTable(lens, table);
    let pos = ip + 256;
    let next = (r16(pos) << 16 | r16(pos + 2)) >>> 0;
    pos += 4;
    let extra = 16;
    const blockEnd = Math.min(op + BLOCK, outSize);
    const consume = (n) => {
      if (n === 0) return;
      next = next << n >>> 0;
      extra -= n;
      if (extra < 0) {
        next = (next | r16(pos) << -extra) >>> 0;
        extra += 16;
        pos += 2;
      }
    };
    while (op < blockEnd) {
      const sym = table[next >>> 17];
      const len = lens[sym];
      if (!len) throw new XpressError(`Invalid Huffman code at output byte ${op}`);
      consume(len);
      if (sym < 256) {
        out[op++] = sym;
        continue;
      }
      const s = sym - 256;
      let mlen = s & 15;
      const obits = s >> 4;
      if (mlen === 15) {
        if (pos >= src.length) throw new XpressError("Compressed data ends inside a match length");
        mlen = src[pos++];
        if (mlen === 255) {
          if (pos + 2 > src.length) throw new XpressError("Compressed data ends inside a match length");
          mlen = src[pos] | src[pos + 1] << 8;
          pos += 2;
          if (mlen === 0) {
            if (pos + 4 > src.length) throw new XpressError("Compressed data ends inside a match length");
            mlen = (src[pos] | src[pos + 1] << 8 | src[pos + 2] << 16 | src[pos + 3] << 24) >>> 0;
            pos += 4;
          }
          if (mlen < 15) throw new XpressError(`Invalid match length at output byte ${op}`);
          mlen -= 15;
        }
        mlen += 15;
      }
      mlen += 3;
      const off = (obits ? next >>> 32 - obits : 0) + (1 << obits);
      consume(obits);
      if (off > op) throw new XpressError(`Match points before the start of the output (offset ${off} at byte ${op})`);
      const end = Math.min(op + mlen, outSize);
      for (; op < end; op++) out[op] = out[op - off];
    }
    ip = pos;
  }
  return out;
}
function buildTable(lens, table) {
  table.fill(0);
  let code = 0;
  let any = false;
  for (let bits = 1; bits <= 15; bits++) {
    for (let sym = 0; sym < 512; sym++) {
      if (lens[sym] !== bits) continue;
      any = true;
      const span = 1 << 15 - bits;
      const start = code << 15 - bits;
      if (start + span > table.length) throw new XpressError("Invalid Huffman table (codes overflow)");
      table.fill(sym, start, start + span);
      code++;
    }
    code <<= 1;
  }
  if (!any) throw new XpressError("Empty Huffman table");
}
var CRC_T;
function crc32(parts) {
  if (!CRC_T) {
    CRC_T = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c2 = n;
      for (let k = 0; k < 8; k++) c2 = c2 & 1 ? 3988292384 ^ c2 >>> 1 : c2 >>> 1;
      CRC_T[n] = c2 >>> 0;
    }
  }
  let c = 4294967295;
  for (const b of parts) for (let i = 0; i < b.length; i++) c = CRC_T[(c ^ b[i]) & 255] ^ c >>> 8;
  return (c ^ 4294967295) >>> 0;
}

// src/plugins/prefetch/scca.ts
var PfError = class extends Error {
};
var u16 = (b, o) => o + 2 <= b.length ? b[o] | b[o + 1] << 8 : 0;
var u32 = (b, o) => o + 4 <= b.length ? (b[o] | b[o + 1] << 8 | b[o + 2] << 16 | b[o + 3] << 24) >>> 0 : 0;
var u64 = (b, o) => o + 8 <= b.length ? BigInt(u32(b, o)) | BigInt(u32(b, o + 4)) << 32n : 0n;
function utf16At(b, o, chars) {
  let s = "";
  for (let i = 0; i < chars && o + 2 * i + 1 < b.length; i++) s += String.fromCharCode(u16(b, o + 2 * i));
  return s;
}
function utf16zAt(b, o, maxBytes) {
  let s = "";
  for (let i = 0; i + 1 < maxBytes && o + i + 1 < b.length; i += 2) {
    const c = u16(b, o + i);
    if (!c) break;
    s += String.fromCharCode(c);
  }
  return s;
}
function looksLikePrefetch(b) {
  if (b.length < 8) return false;
  const scca = (x) => x[4] === 83 && x[5] === 67 && x[6] === 67 && x[7] === 65;
  if (b[0] === 77 && b[1] === 65 && b[2] === 77 && (b[3] & 127) === 4) {
    try {
      return scca(xpressHuffmanDecompress(b.subarray(b[3] & 128 ? 12 : 8), 8));
    } catch {
      return false;
    }
  }
  return scca(b);
}
function parsePrefetch(file) {
  const warnings = [];
  let body = file;
  let compression;
  if (file.length >= 8 && file[0] === 77 && file[1] === 65 && file[2] === 77) {
    const sigByte = file[3];
    const withCrc = (sigByte & 128) !== 0;
    if ((sigByte & 127) !== 4) throw new PfError(`MAM header with compression type ${sigByte & 127} (only 4, Xpress Huffman, is used by Windows for Prefetch)`);
    const dsize = u32(file, 4);
    const dataStart = withCrc ? 12 : 8;
    compression = { signature: `MAM\\x${sigByte.toString(16).padStart(2, "0")}`, decompressedSize: dsize, compressedSize: file.length - dataStart };
    if (withCrc) {
      compression.crcStored = u32(file, 8);
      const head = file.slice(0, 12);
      head[8] = head[9] = head[10] = head[11] = 0;
      compression.crcCalc = crc32([head, file.subarray(12)]);
      if (compression.crcCalc !== compression.crcStored) warnings.push("MAM CRC32 does not match the stored value");
    }
    if (dsize > 64 * 1024 * 1024) throw new PfError(`Decompressed size ${dsize} bytes is too large for a Prefetch file`);
    body = xpressHuffmanDecompress(file.subarray(dataStart), dsize);
  }
  if (body.length < 84) throw new PfError("File is too small for a Prefetch header");
  const signature = String.fromCharCode(body[4], body[5], body[6], body[7]);
  if (signature !== "SCCA") throw new PfError(`Signature is "${signature}", expected SCCA`);
  const version = u32(body, 0);
  const sizeField = u32(body, 12);
  if (sizeField !== body.length) warnings.push(`Size in header (${sizeField}) differs from the ${compression ? "decompressed" : "file"} size (${body.length})`);
  const exeName = utf16zAt(body, 16, 60);
  const hash = u32(body, 76);
  const headerFlags = u32(body, 80);
  const fi = 84;
  const metricsOffset = u32(body, fi);
  const metricsCount = u32(body, fi + 4);
  const traceOffset = u32(body, fi + 8);
  const traceCount = u32(body, fi + 12);
  const stringsOffset = u32(body, fi + 16);
  const stringsSize = u32(body, fi + 20);
  const volumesOffset = u32(body, fi + 24);
  const volumesCount = u32(body, fi + 28);
  const volumesSize = u32(body, fi + 32);
  let layout;
  let runCountAt;
  let timesAt;
  let slots;
  switch (version) {
    case 17:
      layout = "v17 (Windows XP / 2003)";
      timesAt = 120;
      slots = 1;
      runCountAt = 144;
      break;
    case 23:
      layout = "v23 (Windows Vista / 7)";
      timesAt = 128;
      slots = 1;
      runCountAt = 152;
      break;
    case 26:
      layout = "v26 (Windows 8 / 8.1)";
      timesAt = 128;
      slots = 8;
      runCountAt = 208;
      break;
    case 30:
    case 31:
      timesAt = 128;
      slots = 8;
      if (metricsOffset === 296) {
        runCountAt = 200;
        layout = `v${version} (file information 0xD4 bytes)`;
      } else {
        runCountAt = 208;
        layout = `v${version} (file information 0xDC bytes)`;
      }
      break;
    default:
      throw new PfError(`Prefetch format version ${version} is not known`);
  }
  const runTimes = [];
  for (let i = 0; i < slots; i++) runTimes.push(u64(body, timesAt + 8 * i));
  const runCount = u32(body, runCountAt);
  const inBody = (o, n, what) => {
    if (o + n > body.length) {
      warnings.push(`${what} runs past the end of the data`);
      return false;
    }
    return true;
  };
  const filenames = [];
  if (stringsSize && inBody(stringsOffset, stringsSize, "File name strings")) {
    let cur = "";
    for (let o = stringsOffset; o + 1 < stringsOffset + stringsSize; o += 2) {
      const c = u16(body, o);
      if (c) cur += String.fromCharCode(c);
      else {
        if (cur) filenames.push(cur);
        cur = "";
      }
    }
    if (cur) filenames.push(cur);
  }
  const metrics = [];
  const mSize = version === 17 ? 20 : 32;
  if (metricsCount && inBody(metricsOffset, metricsCount * mSize, "Metrics array")) {
    for (let i = 0; i < metricsCount; i++) {
      const e = metricsOffset + i * mSize;
      if (version === 17) {
        const so = u32(body, e + 8);
        const sc = u32(body, e + 12);
        metrics.push({ index: i, a: u32(body, e), b: u32(body, e + 4), fileName: utf16At(body, stringsOffset + so, sc), flags: u32(body, e + 16) });
      } else {
        const so = u32(body, e + 12);
        const sc = u32(body, e + 16);
        metrics.push({
          index: i,
          a: u32(body, e),
          b: u32(body, e + 4),
          avg: u32(body, e + 8),
          fileName: utf16At(body, stringsOffset + so, sc),
          flags: u32(body, e + 20),
          mftEntry: u32(body, e + 24) + u16(body, e + 28) * 4294967296,
          mftSeq: u16(body, e + 30)
        });
      }
    }
  }
  const volumes = [];
  const vSize = version === 17 ? 40 : version === 23 || version === 26 ? 104 : 96;
  if (volumesCount && inBody(volumesOffset, volumesCount * vSize, "Volume information")) {
    for (let i = 0; i < volumesCount; i++) {
      const e = volumesOffset + i * vSize;
      const dpo = u32(body, e);
      const dpl = u32(body, e + 4);
      const created = u64(body, e + 8);
      const serial = u32(body, e + 16);
      const fro = u32(body, e + 20);
      const frs = u32(body, e + 24);
      const dso = u32(body, e + 28);
      const dsc = u32(body, e + 32);
      const devicePath = utf16At(body, volumesOffset + dpo, dpl);
      const dirs = [];
      let p = volumesOffset + dso;
      for (let d = 0; d < dsc; d++) {
        if (p + 2 > body.length) {
          warnings.push(`Volume ${i}: directory strings run past the end`);
          break;
        }
        const n = u16(body, p);
        dirs.push(utf16At(body, p + 2, n));
        p += 2 + 2 * n + 2;
      }
      const fileRefs = [];
      let fileRefsVersion;
      if (frs >= 8 && inBody(volumesOffset + fro, frs, `Volume ${i} file references`)) {
        const fb = volumesOffset + fro;
        fileRefsVersion = u32(body, fb);
        const n = u32(body, fb + 4);
        const start = fb + (version === 17 ? 8 : 16);
        for (let k = 0; k < n && start + 8 * k + 8 <= fb + frs; k++) {
          const r = start + 8 * k;
          fileRefs.push({ entry: u32(body, r) + u16(body, r + 4) * 4294967296, seq: u16(body, r + 6) });
        }
      }
      volumes.push({ index: i, devicePath, created, serial, dirs, fileRefs, fileRefsVersion });
    }
  }
  return {
    compression,
    body,
    version,
    signature,
    sizeField,
    exeName,
    hash,
    headerFlags,
    layout,
    metricsOffset,
    metricsCount,
    traceOffset,
    traceCount,
    stringsOffset,
    stringsSize,
    volumesOffset,
    volumesCount,
    volumesSize,
    runCount,
    runTimes,
    metrics,
    filenames,
    volumes,
    warnings
  };
}
function hashFromName(name) {
  const m = /-([0-9A-F]{8})\.pf$/i.exec(name);
  return m ? parseInt(m[1], 16) : void 0;
}
function exePath(p) {
  const name = p.exeName.toUpperCase();
  if (!name) return "";
  const hit = p.filenames.find((f) => f.toUpperCase().endsWith("\\" + name));
  if (hit) return hit;
  if (name.length >= 29) return p.filenames.find((f) => (f.toUpperCase().split("\\").pop() ?? "").startsWith(name)) ?? "";
  return "";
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

// src/plugins/prefetch/mftlookup.ts
async function lookupPrefetchInMft(file, progress) {
  const head = await file.readRange(0, 4096);
  const alloc = head.length >= 32 ? head[28] | head[29] << 8 | head[30] << 16 : 0;
  const size = alloc === 4096 ? 4096 : 1024;
  const n = Math.floor(file.size / size);
  const dirs = /* @__PURE__ */ new Map();
  const found = [];
  const hash = new Sha256();
  let newest = 0n;
  let index = 0;
  for (let off = 0; off < file.size; off += SLICE) {
    const chunk = await file.readRange(off, Math.min(SLICE, file.size - off));
    hash.update(chunk);
    for (let o = 0; o + size <= chunk.length && index < n; o += size, index++) {
      const raw = chunk.subarray(o, o + size);
      if (raw[0] !== 70 || raw[1] !== 73 || raw[2] !== 76 || raw[3] !== 69) continue;
      const rec = parseFileRecord(raw);
      if (!rec) continue;
      if (rec.si && rec.flags & 1 && rec.si.modified > newest) newest = rec.si.modified;
      const fn = preferredName(rec.fns);
      if (!fn) continue;
      if (rec.flags & 2) {
        if (rec.flags & 1) dirs.set(index, { name: fn.name, parent: fn.parent.entry });
        continue;
      }
      if (!/\.pf$/i.test(fn.name)) continue;
      found.push({
        record: index,
        seq: rec.seq,
        inUse: (rec.flags & 1) !== 0,
        name: fn.name,
        parentPath: "",
        parent: fn.parent.entry,
        si: rec.si ? { created: rec.si.created, modified: rec.si.modified, recordChanged: rec.si.recordChanged, accessed: rec.si.accessed } : void 0,
        fn: { created: fn.created, modified: fn.modified, recordChanged: fn.recordChanged, accessed: fn.accessed },
        size: rec.dataSize
      });
    }
    await progress?.(`Looking up .pf files in $MFT\u2026 ${index.toLocaleString("en-US")} of ${n.toLocaleString("en-US")} records`, Math.min(1, (off + SLICE) / file.size));
  }
  const pathOf = (r) => {
    const parts = [];
    for (let i = 0, cur = r; i < 64 && cur !== 5; i++) {
      const d = dirs.get(cur);
      if (!d) return parts.length ? `?\\${parts.reverse().join("\\")}` : "?";
      parts.push(d.name);
      cur = d.parent;
    }
    return `\\${parts.reverse().join("\\")}`;
  };
  const byName = /* @__PURE__ */ new Map();
  for (const f of found) {
    f.parentPath = pathOf(f.parent);
    if (!/(^|\\)prefetch$/i.test(f.parentPath)) continue;
    const { parent: _p, ...rec } = f;
    const k = f.name.toLowerCase();
    byName.set(k, [...byName.get(k) ?? [], rec].sort((a, b) => Number(b.inUse) - Number(a.inUse)));
  }
  return { file, sha256: hash.hex(), records: n, byName, newestModified: newest };
}

// src/plugins/ntfs/boot.ts
function isNtfsBoot(b) {
  return b.length >= 512 && latin1(b.subarray(3, 11)) === "NTFS    ";
}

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

// src/plugins/ntfs/logfile.ts
function isLogFile(head) {
  const m = latin1(head.subarray(0, 4));
  return (m === "RSTR" || m === "CHKD") && head.length >= 48;
}
var T2 = (s) => `${s} (UTC)`;
var LOG_COLUMNS = [
  { key: "lsn", label: "LSN", mono: true },
  { key: "redoOp", label: "Redo operation" },
  { key: "undoOp", label: "Undo operation" },
  { key: "mftRecord", label: "MFT record", mono: true },
  { key: "name", label: "File name (decoded)" },
  { key: "fileRef", label: "File entry / seq (decoded)", mono: true },
  { key: "parent", label: "Parent entry / seq (decoded)", mono: true },
  { key: "parentPath", label: "Parent path (from $MFT)" },
  { key: "timesFrom", label: "Times from" },
  { key: "c", label: T2("Created"), mono: true },
  { key: "m", label: T2("Modified"), mono: true },
  { key: "r", label: T2("Record changed"), mono: true },
  { key: "a", label: T2("Accessed"), mono: true },
  { key: "path", label: "Path of that record now ($MFT)" },
  { key: "sizes", label: "Sizes (decoded)" },
  { key: "attrs", label: "File attributes (decoded)" },
  { key: "decodedFrom", label: "Decoded from" },
  { key: "detail", label: "Decoded details" },
  { key: "txn", label: "Transaction", mono: true },
  { key: "prev", label: "Previous LSN", mono: true },
  { key: "undoNext", label: "Undo next LSN", mono: true },
  { key: "type", label: "Record type" },
  { key: "targetAttr", label: "Target attribute", mono: true },
  { key: "vcn", label: "Target VCN", mono: true },
  { key: "cbo", label: "Cluster block offset", mono: true },
  { key: "recOff", label: "Record offset", mono: true },
  { key: "attrOff", label: "Attribute offset", mono: true },
  { key: "lcns", label: "LCNs", mono: true },
  { key: "redoLen", label: "Redo length", mono: true },
  { key: "redo", label: "Redo data", mono: true },
  { key: "undoLen", label: "Undo length", mono: true },
  { key: "undo", label: "Undo data", mono: true },
  { key: "where", label: "Found in" },
  { key: "offset", label: "File offset", mono: true },
  { key: "note", label: "Note" }
];

// src/plugins/ntfs/i30.ts
var T3 = (s) => `${s} (UTC)`;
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
  { key: "c", label: T3("Created"), mono: true },
  { key: "m", label: T3("Modified"), mono: true },
  { key: "r", label: T3("Record changed"), mono: true },
  { key: "a", label: T3("Accessed"), mono: true },
  { key: "alloc", label: "Allocated size", mono: true },
  { key: "real", label: "Real size", mono: true },
  { key: "vcn", label: "Block VCN", mono: true }
];

// src/plugins/ntfs/index.ts
var J_NAME = /(^|[\\/:._ -])\$?j$|usnjrnl|\$j[._ -]|^j\.bin$/i;
var MAX_NAME = /(^|[\\/:._ -])\$?max$|usnjrnl.*max/i;
async function ntfsKind(f) {
  if (!f.size) return void 0;
  const head = await f.peek(512);
  const sig = latin1(head.subarray(0, 4));
  if (isNtfsBoot(head)) return "boot";
  if (isLogFile(head)) return "logfile";
  if (sig === "FILE" || sig === "BAAD") return f.size >= 1024 ? "mft" : void 0;
  if (sig === "INDX") return "i30";
  if (MAX_NAME.test(f.name) && f.size >= 32 && f.size <= 64) return "max";
  if (J_NAME.test(f.name)) return "usn";
  if (head.length >= 64) {
    const v = new DataView(head.buffer, head.byteOffset, head.byteLength);
    const len = v.getUint32(0, true);
    const major = v.getUint16(4, true);
    if (len >= 60 && len <= 4096 && len % 8 === 0 && (major === 2 || major === 3) && v.getUint16(major === 2 ? 58 : 74, true) === (major === 2 ? 60 : 76)) return "usn";
  }
  return void 0;
}

// src/plugins/prefetch/index.ts
var PrefetchArtifact = class {
  constructor(id, title, subtitle, sources, entries2, mft) {
    this.id = id;
    this.title = title;
    this.subtitle = subtitle;
    this.sources = sources;
    this.entries = entries2;
    this.mft = mft;
  }
  pluginId = "prefetch";
  category = "Prefetch";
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
  /** Read and parse one file again (for the hex view). Read-only. */
  async reparse(e) {
    return parsePrefetch(await e.file.read());
  }
};
async function prefetchFiles(files2) {
  const pf = [];
  const mft = [];
  const other = [];
  for (const f of files2) {
    if (f.size >= 8 && looksLikePrefetch(await f.peek(4096))) pf.push(f);
    else if (await ntfsKind(f) === "mft") mft.push(f);
    else other.push(f);
  }
  return { pf, mft, other };
}
var MFT_ROLE = "$MFT (file system times)";
var prefetchPlugin = {
  id: "prefetch",
  name: "Prefetch",
  description: "Run counts, run times, volumes and files loaded, from .pf files.",
  route: "prefetch",
  layout: "prefetch",
  card: {
    title: "Prefetch",
    summary: "Run counts, last run times and files loaded, from .pf files.",
    icon: ["M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z", "M12 7v5l3 3"],
    tone: "teal",
    accepts: ["*.pf", "Prefetch folder", "$MFT (optional, for MACB times)"]
  },
  async claim(files2) {
    const { pf, mft } = await prefetchFiles(files2);
    if (!pf.length) return [];
    return [{ pluginId: "prefetch", primary: pf[0], related: [...pf.slice(1), ...mft.slice(0, 1)], kind: "Prefetch files" }];
  },
  async open(claim, ctx) {
    const { pf: all, mft: mftFiles } = await prefetchFiles([claim.primary, ...claim.related]);
    const sources = [];
    const entries2 = [];
    for (let i = 0; i < all.length; i++) {
      const f = all[i];
      if (i % 10 === 0) await ctx.progress?.(`Reading ${f.name} (${i + 1} of ${all.length})\u2026`, i / all.length * (mftFiles.length ? 0.2 : 0.95));
      const bytes = await f.read();
      const sha2562 = await ctx.hash(bytes);
      sources.push({ file: f, role: "Prefetch file", sha256AtLoad: sha2562 });
      const e = { id: i, file: f, sha256: sha2562, exePath: "", lastRun: "", mft: [] };
      try {
        const pf = parsePrefetch(bytes);
        e.exePath = exePath(pf);
        e.lastRun = filetimeToString(pf.runTimes[0] ?? 0n);
        const nh = hashFromName(f.name);
        e.hashMatch = nh === void 0 ? void 0 : nh === pf.hash;
        pf.body = new Uint8Array(0);
        e.pf = pf;
      } catch (err) {
        e.error = err instanceof Error ? err.message : String(err);
      }
      entries2.push(e);
    }
    let mft;
    if (mftFiles.length) {
      mft = await lookupPrefetchInMft(mftFiles[0], (m, f) => ctx.progress?.(m, 0.2 + f * 0.75));
      sources.push({ file: mftFiles[0], role: MFT_ROLE, sha256AtLoad: mft.sha256 });
      for (const e of entries2) e.mft = mft.byName.get(e.file.name.toLowerCase()) ?? [];
    }
    const title = all.length === 1 ? all[0].name : `${all.length} Prefetch files`;
    return new PrefetchArtifact(ctx.newId("prefetch"), title, all.length === 1 ? all[0].path : "", sources, entries2, mft);
  }
};

// src/plugins/prefetch/dashboard.ts
function runTimeline(entries2) {
  const out = [];
  for (const e of entries2) {
    e.pf?.runTimes.forEach((t, slot) => {
      const s = filetimeToString(t);
      if (s) out.push({ entry: e, slot, time: s });
    });
  }
  return out.sort((a, b) => a.time < b.time ? 1 : a.time > b.time ? -1 : 0);
}

// tools/compare-pecmd.ts
var args = process.argv.slice(2);
var opt = (k) => {
  const i = args.indexOf(`--${k}`);
  return i >= 0 ? args[i + 1] : void 0;
};
var dir = opt("pf");
var csvPath = opt("csv");
var outPath = opt("out") ?? "prefetch-compare.txt";
function parseCsv(text) {
  const rows = [];
  let row = [];
  let cell = "";
  let q = false;
  const t = text.replace(/^﻿/, "");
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
  return rows;
}
var hex8 = (n) => n.toString(16).toUpperCase().padStart(8, "0");
var lines = [];
var log = (s = "") => {
  lines.push(s);
  console.log(s);
};
var names = readdirSync(dir).filter((n) => statSync(join(dir, n)).isFile()).sort();
var hashBefore = new Map(names.map((n) => [n, createHash("sha256").update(readFileSync(join(dir, n))).digest("hex")]));
var files = names.map((n) => fromBytes(n, new Uint8Array(readFileSync(join(dir, n))), n));
var mftPath = opt("mft");
if (mftPath) files.push(bigFile(mftPath));
var claims = await prefetchPlugin.claim(files);
var art = claims.length ? await prefetchPlugin.open(claims[0], context) : void 0;
var entries = art?.entries ?? [];
log(`Folder: ${dir}`);
log(`Files in folder: ${names.length}; taken as Prefetch: ${entries.length}; left out: ${names.length - entries.length} (${names.filter((n) => !entries.some((e) => e.file.name === n)).join(", ")})`);
log(`Parsed: ${entries.filter((e) => e.pf).length}; not parsed: ${entries.filter((e) => e.error).map((e) => `${e.file.name} (${e.error})`).join("; ") || "none"}`);
log(`Hash in name differs from hash inside: ${entries.filter((e) => e.hashMatch === false).map((e) => e.file.name).join(", ") || "none"}`);
log(`Total runs: ${entries.reduce((s, e) => s + (e.pf?.runCount ?? 0), 0)}; stored run times: ${runTimeline(entries).length}`);
var warn = entries.filter((e) => e.pf?.warnings.length);
log(`Reader notes: ${warn.length ? warn.map((e) => `${e.file.name}: ${e.pf.warnings.join("; ")}`).join(" | ") : "none"}`);
if (art?.mft) {
  const m = art.mft;
  const inPf = [...m.byName.values()].reduce((s, v) => s + v.length, 0);
  log("");
  log(`$MFT: ${mftPath}, ${m.records} records, SHA-256 ${m.sha256}`);
  log(`.pf records in a Prefetch folder: ${inPf}; loaded .pf files found: ${entries.filter((e) => e.mft.length).length} of ${entries.length}; newest SI modified in $MFT: ${filetimeToString(m.newestModified)}`);
  const ce = entries.find((e) => /^CMD\.EXE-0BD30981\.pf$/i.test(e.file.name));
  if (ce?.mft[0]) {
    const r = ce.mft[0];
    log(`Example ${ce.file.name}: record ${r.record}-${r.seq} ${r.inUse ? "in use" : "deleted"} ${r.parentPath}; SI M ${filetimeToString(r.si?.modified ?? 0n)} A ${filetimeToString(r.si?.accessed ?? 0n)} C ${filetimeToString(r.si?.recordChanged ?? 0n)} B ${filetimeToString(r.si?.created ?? 0n)}; FN M ${filetimeToString(r.fn?.modified ?? 0n)} A ${filetimeToString(r.fn?.accessed ?? 0n)} C ${filetimeToString(r.fn?.recordChanged ?? 0n)} B ${filetimeToString(r.fn?.created ?? 0n)}`);
  }
  const ecsv = opt("mftecmd");
  if (ecsv) {
    const text = readFileSync(ecsv, "utf8");
    const headEnd = text.indexOf("\n");
    const head = parseCsv(text.slice(0, headEnd))[0];
    const ix = (k) => head.indexOf(k);
    const rows = text.slice(headEnd + 1).split("\n").filter((l) => /\.pf,\.pf,/i.test(l)).map((l) => parseCsv(l)[0]).filter((r) => /\\prefetch$/i.test(r[ix("ParentPath")] ?? ""));
    log(`MFTECmd .pf rows in a Prefetch folder: ${rows.length}`);
    const ours = /* @__PURE__ */ new Map();
    for (const list of m.byName.values()) for (const r of list) ours.set(`${r.record}|${r.name.toLowerCase()}`, r);
    let same = 0;
    const diffs = [];
    let missing = 0;
    for (const r of rows) {
      const k = `${r[ix("EntryNumber")]}|${(r[ix("FileName")] ?? "").toLowerCase()}`;
      const o = ours.get(k);
      if (!o) {
        missing++;
        if (missing <= 5) diffs.push(`not found by us: ${k}`);
        continue;
      }
      const t = (x) => filetimeToString(x ?? 0n);
      const pairs = [
        ["Created0x10", t(o.si?.created), ""],
        ["LastModified0x10", t(o.si?.modified), ""],
        ["LastRecordChange0x10", t(o.si?.recordChanged), ""],
        ["LastAccess0x10", t(o.si?.accessed), ""],
        ["Created0x30", t(o.fn?.created), "Created0x10"],
        ["LastModified0x30", t(o.fn?.modified), "LastModified0x10"],
        ["LastRecordChange0x30", t(o.fn?.recordChanged), "LastRecordChange0x10"],
        ["LastAccess0x30", t(o.fn?.accessed), "LastAccess0x10"]
      ];
      let ok = true;
      for (const [col, val, fallback] of pairs) {
        let theirs = r[ix(col)] ?? "";
        if (!theirs && fallback) theirs = r[ix(fallback)] ?? "";
        if (theirs !== val) {
          ok = false;
          diffs.push(`${k} ${col}: ours "${val}" MFTECmd "${theirs}"`);
        }
      }
      if (String(o.seq) !== r[ix("SequenceNumber")] || String(o.inUse) !== (r[ix("InUse")] ?? "").toLowerCase()) {
        ok = false;
        diffs.push(`${k} seq/inuse: ours ${o.seq}/${o.inUse} MFTECmd ${r[ix("SequenceNumber")]}/${r[ix("InUse")]}`);
      }
      if (ok) same++;
    }
    log(`SI/FN times vs MFTECmd: ${same} records identical, ${rows.length - same} different (${missing} of them not found by us); ours not in MFTECmd: ${ours.size - (rows.length - missing)}`);
    diffs.slice(0, 15).forEach((x) => log(`  ${x}`));
  }
}
var decompDir = opt("decomp");
if (decompDir) {
  let same = 0;
  const bad = [];
  for (const e of entries) {
    const win = join(decompDir, e.file.name);
    let theirs;
    try {
      theirs = new Uint8Array(readFileSync(win));
    } catch {
      bad.push(`${e.file.name}: no Windows-decompressed file`);
      continue;
    }
    const ours = (await art.reparse(e)).body;
    if (ours.length === theirs.length && ours.every((x, i) => x === theirs[i])) same++;
    else {
      let i = 0;
      while (i < Math.min(ours.length, theirs.length) && ours[i] === theirs[i]) i++;
      bad.push(`${e.file.name}: sizes ${ours.length} / ${theirs.length}, first different byte at ${i}`);
    }
  }
  log("");
  log(`Decompression vs Windows (${decompDir}): ${same} identical, ${bad.length} different`);
  bad.slice(0, 20).forEach((x) => log(`  ${x}`));
}
if (csvPath && !existsSync(csvPath)) log(`PECmd CSV not found: ${csvPath}`);
else if (csvPath) {
  const rows = parseCsv(readFileSync(csvPath, "utf8")).filter((r) => r.length > 1);
  const head = rows[0];
  const col = (r, name) => {
    const i = head.indexOf(name);
    return i >= 0 ? r[i] ?? "" : void 0;
  };
  log("");
  log(`PECmd CSV: ${csvPath}, ${rows.length - 1} rows, columns: ${head.join(", ")}`);
  const byName = /* @__PURE__ */ new Map();
  for (const r of rows.slice(1)) {
    const src = col(r, "SourceFilename") ?? "";
    byName.set(src.split(/[\\/]/).pop().toLowerCase(), r);
  }
  const diffs = /* @__PURE__ */ new Map();
  const same = /* @__PURE__ */ new Map();
  const note = (field, ok, msg) => {
    if (ok) same.set(field, (same.get(field) ?? 0) + 1);
    else diffs.set(field, [...diffs.get(field) ?? [], msg]);
  };
  const normTime = (s) => s.trim().replace("T", " ").replace(/Z$/, "");
  const normList = (s) => s.split(/,\s*/).map((x) => x.trim()).filter(Boolean);
  let missing = 0;
  for (const e of entries) {
    const r = byName.get(e.file.name.toLowerCase());
    if (!r) {
      missing++;
      log(`Not in PECmd output: ${e.file.name}`);
      continue;
    }
    const p = e.pf;
    if (!p) {
      note("ParsingError", false, `${e.file.name}: ours failed (${e.error}), PECmd: ${col(r, "ParsingError")}`);
      continue;
    }
    const f = e.file.name;
    const cmp = (field, ours) => {
      const theirs = col(r, field);
      if (theirs === void 0) return;
      note(field, ours === theirs.trim(), `${f}: ours "${ours}" PECmd "${theirs}"`);
    };
    cmp("ExecutableName", p.exeName);
    cmp("Hash", hex8(p.hash));
    cmp("Size", String(p.sizeField));
    cmp("RunCount", String(p.runCount));
    const lr = col(r, "LastRun");
    if (lr !== void 0) note("LastRun", normTime(lr) === filetimeToString(p.runTimes[0] ?? 0n), `${f}: ours "${filetimeToString(p.runTimes[0] ?? 0n)}" PECmd "${lr}"`);
    for (let i = 0; i < 7; i++) {
      const v = col(r, `PreviousRun${i}`);
      if (v === void 0) continue;
      const ours = filetimeToString(p.runTimes[i + 1] ?? 0n);
      note(`PreviousRun${i}`, normTime(v) === ours, `${f}: ours "${ours}" PECmd "${v}"`);
    }
    for (let i = 0; i < 2; i++) {
      const vn = col(r, `Volume${i}Name`);
      if (vn === void 0) continue;
      const vol = p.volumes[i];
      note(`Volume${i}Name`, vn.trim() === (vol?.devicePath ?? ""), `${f}: ours "${vol?.devicePath ?? ""}" PECmd "${vn}"`);
      const vs = col(r, `Volume${i}Serial`) ?? "";
      note(`Volume${i}Serial`, vs.trim().toUpperCase() === (vol ? hex8(vol.serial) : ""), `${f}: ours "${vol ? hex8(vol.serial) : ""}" PECmd "${vs}"`);
      const vc = col(r, `Volume${i}Created`) ?? "";
      note(`Volume${i}Created`, normTime(vc) === (vol ? filetimeToString(vol.created) : ""), `${f}: ours "${vol ? filetimeToString(vol.created) : ""}" PECmd "${vc}"`);
    }
    const dirs = col(r, "Directories");
    if (dirs !== void 0) {
      const ours = p.volumes.flatMap((v) => v.dirs);
      const theirs = normList(dirs);
      note("Directories", ours.join("|") === theirs.join("|"), `${f}: ours ${ours.length} PECmd ${theirs.length}; first difference: ${firstDiff(ours, theirs)}`);
    }
    const fl = col(r, "FilesLoaded");
    if (fl !== void 0) {
      const ours = p.metrics.length ? p.metrics.map((m) => m.fileName) : p.filenames;
      const theirs = normList(fl);
      note("FilesLoaded", ours.join("|") === theirs.join("|"), `${f}: ours ${ours.length} PECmd ${theirs.length}; first difference: ${firstDiff(ours, theirs)}`);
    }
    const pe = col(r, "ParsingError");
    if (pe !== void 0) note("ParsingError", !/true/i.test(pe), `${f}: PECmd ParsingError ${pe}`);
  }
  log(`Files missing from PECmd output: ${missing}; PECmd rows not ours: ${[...byName.keys()].filter((k) => !entries.some((e) => e.file.name.toLowerCase() === k)).join(", ") || "none"}`);
  log("");
  log("Field                 same   different");
  const fields = [.../* @__PURE__ */ new Set([...same.keys(), ...diffs.keys()])];
  for (const k of fields) log(`${k.padEnd(20)} ${String(same.get(k) ?? 0).padStart(6)} ${String(diffs.get(k)?.length ?? 0).padStart(10)}`);
  for (const [k, v] of diffs) {
    log("");
    log(`== ${k}: ${v.length} different (first 10)`);
    v.slice(0, 10).forEach((x) => log(`  ${x}`));
  }
}
var changed = names.filter((n) => createHash("sha256").update(readFileSync(join(dir, n))).digest("hex") !== hashBefore.get(n));
log("");
log(`Folder hashes after the run: ${changed.length ? `CHANGED: ${changed.join(", ")}` : "unchanged"}`);
writeFileSync(outPath, lines.join("\n") + "\n");
function bigFile(path) {
  const size = statSync(path).size;
  const name = path.split(/[\\/]/).pop();
  const range = (offset, length) => {
    const fd = openSync(path, "r");
    try {
      const buf = Buffer.alloc(Math.max(0, Math.min(length, size - offset)));
      readSync(fd, buf, 0, buf.length, offset);
      return new Uint8Array(buf.buffer, buf.byteOffset, buf.length);
    } finally {
      closeSync(fd);
    }
  };
  return { name, path, size, peek: async (n) => range(0, n), read: async () => range(0, size), readRange: async (o, n) => range(o, n) };
}
function firstDiff(a, b) {
  for (let i = 0; i < Math.max(a.length, b.length); i++) if (a[i] !== b[i]) return `#${i + 1} ours "${a[i] ?? ""}" PECmd "${b[i] ?? ""}"`;
  return "none";
}
