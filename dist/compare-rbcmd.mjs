// tools/compare-rbcmd.ts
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

// src/plugins/recyclebin/ifile.ts
function parseIFile(b) {
  if (b.length === 0) throw new Error("Empty file (0 bytes), nothing to parse");
  if (b.length < 24) throw new Error(`Too short for a $I file (${b.length} bytes, needs at least 24)`);
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const header = v.getBigUint64(0, true);
  const size = v.getBigUint64(8, true);
  const deleted = v.getBigUint64(16, true);
  const warnings = [];
  if (header === 1n) {
    const end = Math.min(b.length, 24 + 520);
    const path = utf16z(b, 24, end);
    if (b.length !== 544) warnings.push(`Version 1 files are 544 bytes; this one is ${b.length} bytes.`);
    return { version: 1, size, deleted, path, expectedSize: 544, warnings };
  }
  if (header === 2n) {
    if (b.length < 28) throw new Error(`Version 2 header but only ${b.length} bytes (needs at least 28)`);
    const chars = v.getUint32(24, true);
    const want = 28 + chars * 2;
    let end = want;
    if (want > b.length) {
      warnings.push(`Stored path length is ${chars} characters (${want} bytes in all) but the file has only ${b.length} bytes; the path is read up to the end of the file.`);
      end = b.length;
    } else if (want < b.length) {
      warnings.push(`File has ${b.length - want} bytes after the path.`);
    }
    const path = utf16z(b, 28, end);
    if (chars > 0 && want <= b.length && (b[want - 2] !== 0 || b[want - 1] !== 0)) warnings.push("The last stored path character is not a closing NUL.");
    return { version: 2, size, deleted, path, pathChars: chars, expectedSize: want, warnings };
  }
  throw new Error(`Unknown $I header value ${header} (expected 1 or 2)`);
}
function utf16z(b, start, end) {
  let s = "";
  for (let o = start; o + 1 < end; o += 2) {
    const c = b[o] | b[o + 1] << 8;
    if (c === 0) break;
    s += String.fromCharCode(c);
  }
  return s;
}
function rbSuffix(name) {
  if (/^\$I30$/i.test(name) || /^\$Recycle\.Bin$/i.test(name)) return void 0;
  const m = /^\$([IR])([^.]{6}(?:\..*)?)$/i.exec(name);
  if (!m) return void 0;
  return { kind: m[1].toUpperCase(), suffix: m[2] };
}

// src/plugins/recyclebin/index.ts
function rStatus(x) {
  if (!x.iFile) return "no-i";
  if (!x.rName) return "missing";
  if (x.rSize === 0) return "empty";
  return "found";
}
var RecycleBinArtifact = class {
  constructor(id, title, subtitle, sources, items2, sids) {
    this.id = id;
    this.title = title;
    this.subtitle = subtitle;
    this.sources = sources;
    this.items = items2;
    this.sids = sids;
  }
  pluginId = "recyclebin";
  category = "Recycle Bin";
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
  /** Read the $I bytes again (for the hex view). Read-only. */
  async iBytes(x) {
    return x.iFile ? x.iFile.read() : new Uint8Array(0);
  }
};
var SID_RE = /^S-1-\d+(-\d+)*$/i;
function segs(f) {
  return f.path.split(/[\\/]/).filter(Boolean);
}
function classify(f) {
  const s = segs(f);
  if (!s.length) return void 0;
  if (/^\$I30$/i.test(s[s.length - 1])) return void 0;
  for (let i = 0; i < s.length - 1; i++) {
    const r2 = rbSuffix(s[i]);
    if (r2?.kind === "R") return { kind: "R", dir: s.slice(0, i).join("/"), suffix: r2.suffix, rel: s.slice(i + 1).join("/"), rName: s[i] };
  }
  const r = rbSuffix(s[s.length - 1]);
  if (!r) return void 0;
  return { kind: r.kind, dir: s.slice(0, -1).join("/"), suffix: r.suffix, rel: "", rName: s[s.length - 1] };
}
function recycleBinFiles(files2) {
  return files2.filter((f) => classify(f));
}
function sidOf(dir2) {
  const last = dir2.split("/").pop() ?? "";
  return SID_RE.test(last) ? last : "";
}
var recycleBinPlugin = {
  id: "recyclebin",
  name: "Recycle Bin",
  description: "Original paths, sizes and deletion times from $I files, paired with the $R content.",
  route: "recyclebin",
  layout: "recyclebin",
  card: {
    title: "Recycle Bin",
    summary: "Original paths, sizes and deletion times from $I files, with the $R content to download.",
    icon: ["M4 7h16", "M9 7V4h6v3", "M6 7l1 13h10l1-13"],
    tone: "orange",
    accepts: ["$I*", "$R*", "$Recycle.Bin folder"]
  },
  async claim(files2) {
    const rb = recycleBinFiles(files2);
    if (!rb.length) return [];
    return [{ pluginId: "recyclebin", primary: rb[0], related: rb.slice(1), kind: "Recycle Bin files" }];
  },
  async open(claim, ctx) {
    const all = [claim.primary, ...claim.related];
    const sources = [];
    const byKey = /* @__PURE__ */ new Map();
    const sidSet = /* @__PURE__ */ new Set();
    const item = (dir2, suffix) => {
      const key = `${dir2.toLowerCase()}|${suffix.toLowerCase()}`;
      let x = byKey.get(key);
      if (!x) {
        x = { id: byKey.size, sid: sidOf(dir2), dir: dir2, suffix, deleted: "", rFiles: [], rSize: 0 };
        byKey.set(key, x);
      }
      return x;
    };
    let done = 0;
    const total = all.reduce((s, f) => s + f.size, 0) || 1;
    for (let n = 0; n < all.length; n++) {
      const f = all[n];
      const c = classify(f);
      if (n % 20 === 0) await ctx.progress?.(`Reading ${f.name} (${n + 1} of ${all.length})\u2026`, done / total * 0.95);
      const sid = sidOf(c.dir);
      if (sid) sidSet.add(sid);
      const x = item(c.dir, c.suffix);
      if (c.kind === "I") {
        const bytes = await f.read();
        const sha2562 = await ctx.hash(bytes);
        sources.push({ file: f, role: "$I file", sha256AtLoad: sha2562 });
        x.iFile = f;
        x.iSha = sha2562;
        try {
          x.i = parseIFile(bytes);
          x.deleted = filetimeToString(x.i.deleted);
        } catch (err) {
          x.iError = err instanceof Error ? err.message : String(err);
        }
      } else {
        const sha2562 = f.size > BIG_FILE && ctx.hashFile ? await ctx.hashFile(f) : await ctx.hash(await f.read());
        sources.push({ file: f, role: c.rel ? `File in ${c.rName}` : "$R file", sha256AtLoad: sha2562 });
        x.rName = c.rName;
        x.rKind = c.rel ? "folder" : "file";
        x.rFiles.push({ rel: c.rel, file: f, sha256: sha2562 });
        x.rSize += f.size;
      }
      done += f.size;
    }
    for (const f of all) for (const s of segs(f)) if (SID_RE.test(s)) sidSet.add(s);
    const items2 = [...byKey.values()];
    for (const x of items2) x.rFiles.sort((a, b) => a.rel.localeCompare(b.rel));
    const nI = items2.filter((x) => x.iFile).length;
    const title = all.length === 1 ? claim.primary.name : `Recycle Bin, ${nI} $I file${nI === 1 ? "" : "s"}`;
    return new RecycleBinArtifact(ctx.newId("recyclebin"), title, "", sources, items2, [...sidSet].sort());
  }
};

// src/plugins/recyclebin/zip.ts
var CRC_TABLE;
function crc32(b) {
  if (!CRC_TABLE) {
    CRC_TABLE = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c2 = n;
      for (let k = 0; k < 8; k++) c2 = c2 & 1 ? 3988292384 ^ c2 >>> 1 : c2 >>> 1;
      CRC_TABLE[n] = c2 >>> 0;
    }
  }
  let c = 4294967295;
  for (let i = 0; i < b.length; i++) c = CRC_TABLE[(c ^ b[i]) & 255] ^ c >>> 8;
  return (c ^ 4294967295) >>> 0;
}
var ZIP_LIMIT = 4294967294;
function buildZip(files2) {
  const enc = new TextEncoder();
  const parts = [];
  const central = [];
  let offset = 0;
  for (const f of files2) {
    const name = enc.encode(f.name);
    const crc = crc32(f.data);
    const size = f.data.length;
    if (offset + 30 + name.length + size > ZIP_LIMIT || files2.length > 65535) throw new Error("Too large for a zip without ZIP64; download the files one by one.");
    const lh = new Uint8Array(30 + name.length);
    const l = new DataView(lh.buffer);
    l.setUint32(0, 67324752, true);
    l.setUint16(4, 10, true);
    l.setUint16(6, 2048, true);
    l.setUint16(8, 0, true);
    l.setUint16(10, 0, true);
    l.setUint16(12, 0, true);
    l.setUint32(14, crc, true);
    l.setUint32(18, size, true);
    l.setUint32(22, size, true);
    l.setUint16(26, name.length, true);
    l.setUint16(28, 0, true);
    lh.set(name, 30);
    const ch = new Uint8Array(46 + name.length);
    const c = new DataView(ch.buffer);
    c.setUint32(0, 33639248, true);
    c.setUint16(4, 831, true);
    c.setUint16(6, 10, true);
    c.setUint16(8, 2048, true);
    c.setUint16(10, 0, true);
    c.setUint16(12, 0, true);
    c.setUint16(14, 0, true);
    c.setUint32(16, crc, true);
    c.setUint32(20, size, true);
    c.setUint32(24, size, true);
    c.setUint16(28, name.length, true);
    c.setUint32(42, offset, true);
    ch.set(name, 46);
    parts.push(lh, f.data);
    central.push(ch);
    offset += lh.length + size;
  }
  const cdSize = central.reduce((s, x) => s + x.length, 0);
  const end = new Uint8Array(22);
  const e = new DataView(end.buffer);
  e.setUint32(0, 101010256, true);
  e.setUint16(8, files2.length, true);
  e.setUint16(10, files2.length, true);
  e.setUint32(12, cdSize, true);
  e.setUint32(16, offset, true);
  return [...parts, ...central, end];
}

// tools/compare-rbcmd.ts
var args = process.argv.slice(2);
var opt = (k) => {
  const i = args.indexOf(`--${k}`);
  return i >= 0 ? args[i + 1] : void 0;
};
var dir = opt("dir");
var csvPath = opt("csv");
var outPath = opt("out") ?? "recyclebin-compare.txt";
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
var paths = walk(dir).sort();
var before = new Map(paths.map((p) => [p, sha(readFileSync(p))]));
var top = dir.split(/[\\/]/).filter(Boolean).pop();
var files = paths.map((p) => fromBytes(p.split(sep).pop(), new Uint8Array(readFileSync(p)), [top, ...relative(dir, p).split(sep)].join("/")));
var claims = await recycleBinPlugin.claim(files);
var art = claims.length ? await recycleBinPlugin.open(claims[0], context) : void 0;
var items = art?.items ?? [];
log(`Folder: ${dir}`);
log(`Files: ${paths.length}; taken: ${art?.sources.length ?? 0}; left out: ${paths.length - (art?.sources.length ?? 0)}`);
log(`Items: ${items.length}; $I parsed: ${items.filter((x) => x.i).length}; SIDs: ${art?.sids.join(", ")}`);
log("");
for (const x of items) {
  log(`[${x.sid}] $I${x.suffix}`);
  if (x.iFile) log(`  $I: ${x.iFile.size} bytes, sha256 ${x.iSha}${x.iError ? `, NOT PARSED: ${x.iError}` : ""}`);
  if (x.i) log(`  version ${x.i.version} | size ${x.i.size} | deleted ${x.deleted} UTC | path ${x.i.path}${x.i.warnings.length ? ` | notes: ${x.i.warnings.join(" ")}` : ""}`);
  log(`  $R: ${x.rName ?? "-"} ${x.rKind ?? ""} ${x.rName ? `${x.rSize} bytes in ${x.rFiles.length} file(s)` : ""} -> ${rStatus(x)}`);
  for (const f of x.rFiles) log(`    ${f.rel || "(file)"}  ${f.file.size}  ${f.sha256}`);
  if (x.rKind === "folder" && x.rFiles.length) {
    const inputs = await Promise.all(x.rFiles.map(async (f) => ({ name: f.rel, data: await f.file.read() })));
    const parts = buildZip(inputs);
    log(`    zip: ${parts.reduce((s, p) => s + p.length, 0)} bytes, CRC-32 ${inputs.map((i) => crc32(i.data).toString(16).padStart(8, "0")).join(" ")}`);
  }
}
if (csvPath) {
  const rows = parseCsv(readFileSync(csvPath, "utf8")).filter((r) => r.length > 1);
  const head = rows.shift();
  const col = (n) => head.indexOf(n);
  log("");
  log(`RBCmd CSV: ${csvPath}, ${rows.length} rows, columns ${head.join(", ")}`);
  let same = 0;
  let diff = 0;
  const seen = /* @__PURE__ */ new Set();
  for (const r of rows) {
    const src = r[col("SourceName")];
    const name = src.split(/[\\/]/).pop();
    seen.add(name.toLowerCase());
    const x = items.find((y) => y.iFile?.name.toLowerCase() === name.toLowerCase());
    if (!x) {
      log(`  ${name}: in RBCmd only`);
      diff++;
      continue;
    }
    const ours = { FileName: x.i?.path ?? "", FileSize: x.i ? String(x.i.size) : "", DeletedOn: x.deleted, FileType: x.i ? `$I` : "" };
    const fields = [
      ["FileName", ours.FileName, r[col("FileName")]],
      ["FileSize", ours.FileSize, r[col("FileSize")]],
      ["DeletedOn", ours.DeletedOn, r[col("DeletedOn")]]
    ];
    const bad = fields.filter(([k, a, b]) => k === "DeletedOn" ? !sameTime(a, b) : a !== b);
    if (bad.length) {
      diff++;
      log(`  ${name}: DIFFERENT ${bad.map(([k, a, b]) => `${k} ours="${a}" rbcmd="${b}"`).join("; ")}`);
    } else {
      same++;
      log(`  ${name}: same (FileName, FileSize, DeletedOn; RBCmd FileType ${r[col("FileType")]})`);
    }
  }
  for (const x of items) if (x.iFile && !seen.has(x.iFile.name.toLowerCase())) log(`  ${x.iFile.name}: ours only (${x.iError ?? "parsed"})`);
  log(`Same: ${same}; different: ${diff}`);
}
function sameTime(ours, theirs) {
  const t = theirs.trim();
  return t === ours || ours.startsWith(t) || t.length > 19 && ours.startsWith(t.replace(/0+$/, ""));
}
var after = new Map(paths.map((p) => [p, sha(readFileSync(p))]));
var changed = paths.filter((p) => before.get(p) !== after.get(p));
log("");
log(`Hashes before/after: ${changed.length ? `CHANGED: ${changed.join(", ")}` : `unchanged (${paths.length} files)`}`);
writeFileSync(outPath, lines.join("\n") + "\n");
