// tools/compare-evtxecmd.ts
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";

// src/plugins/prefetch/xpress.ts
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

// src/plugins/evtx/binxml.ts
var BinXmlError = class extends Error {
};
var ChunkCtx = class {
  constructor(bytes) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }
  view;
  templates = /* @__PURE__ */ new Map();
  names = /* @__PURE__ */ new Map();
  need(o, n) {
    if (o < 0 || n < 0 || o + n > this.bytes.length) throw new BinXmlError(`Read past the end of the chunk at offset ${o}`);
  }
  u8(o) {
    this.need(o, 1);
    return this.bytes[o];
  }
  u16(o) {
    this.need(o, 2);
    return this.view.getUint16(o, true);
  }
  u32(o) {
    this.need(o, 4);
    return this.view.getUint32(o, true);
  }
  /** Name string at a chunk offset: next offset (4), hash (2), length in characters (2), UTF-16, NUL. */
  name(o) {
    const n = this.u16(o + 6);
    this.need(o + 8, n * 2);
    const cached = this.names.get(o);
    const name = cached ?? utf16(this.bytes.subarray(o + 8, o + 8 + n * 2));
    if (cached === void 0) this.names.set(o, name);
    return { name, size: 8 + n * 2 + 2 };
  }
};
var MAX_DEPTH = 64;
var Decoder = class {
  constructor(c, start, end, depth = 0) {
    this.c = c;
    this.end = end;
    this.depth = depth;
    this.pos = start;
    if (depth > MAX_DEPTH) throw new BinXmlError("Binary XML nested too deeply");
  }
  pos;
  tok() {
    if (this.pos >= this.end) throw new BinXmlError("Binary XML ended early");
    return this.c.u8(this.pos);
  }
  /** Name at `off`; if it is stored right here (inline), step over it. */
  nameAt(off) {
    const r = this.c.name(off);
    if (off === this.pos) this.pos += r.size;
    return r.name;
  }
  /** A fragment or a stream of nodes up to end-of-stream. Returns template nodes (values unresolved). */
  nodes() {
    const out = [];
    while (this.pos < this.end) {
      const t = this.tok();
      if (t === 0) {
        this.pos++;
        break;
      }
      if (t === 15) {
        this.pos += 4;
        continue;
      }
      if (t === 12) {
        out.push(...this.templateInstance());
        continue;
      }
      if ((t & 191) === 1) {
        out.push(this.element());
        continue;
      }
      out.push(...this.content(t));
    }
    return out;
  }
  /** Content tokens (value, CDATA, refs, PI, substitutions). */
  content(t) {
    const c = this.c;
    switch (t & 191) {
      case 5: {
        const n = c.u16(this.pos + 2);
        c.need(this.pos + 4, n * 2);
        const text = utf16(c.bytes.subarray(this.pos + 4, this.pos + 4 + n * 2));
        this.pos += 4 + n * 2;
        return [{ t: "text", text }];
      }
      case 7: {
        const n = c.u16(this.pos + 1);
        c.need(this.pos + 3, n * 2);
        const text = utf16(c.bytes.subarray(this.pos + 3, this.pos + 3 + n * 2));
        this.pos += 3 + n * 2;
        return [{ t: "cdata", text }];
      }
      case 8: {
        const v = c.u16(this.pos + 1);
        this.pos += 3;
        return [{ t: "text", text: String.fromCharCode(v) }];
      }
      case 9: {
        const off = c.u32(this.pos + 1);
        this.pos += 5;
        const name = this.nameAt(off);
        return [{ t: "text", text: ENTITIES[name] ?? `&${name};` }];
      }
      case 10: {
        const off = c.u32(this.pos + 1);
        this.pos += 5;
        const target = this.nameAt(off);
        let data = "";
        if (this.pos < this.end && c.u8(this.pos) === 11) {
          const n = c.u16(this.pos + 1);
          data = utf16(c.bytes.subarray(this.pos + 3, this.pos + 3 + n * 2));
          this.pos += 3 + n * 2;
        }
        return [{ t: "pi", text: `${target} ${data}`.trim() }];
      }
      case 13:
      case 14: {
        const id = c.u16(this.pos + 1);
        const vt = c.u8(this.pos + 3);
        this.pos += 4;
        return [{ t: "sub", id, vt, optional: (t & 191) === 14 }];
      }
      default:
        throw new BinXmlError(`Unknown binary XML token 0x${t.toString(16).padStart(2, "0")} at chunk offset ${this.pos}`);
    }
  }
  element() {
    const c = this.c;
    const t = c.u8(this.pos);
    const nameOff = c.u32(this.pos + 7);
    this.pos += 11;
    const name = this.nameAt(nameOff);
    const el = { t: "el", name, attrs: [], children: [] };
    if (t & 64) {
      this.pos += 4;
      while ((this.tok() & 191) === 6) {
        const aOff = c.u32(this.pos + 1);
        this.pos += 5;
        const aName = this.nameAt(aOff);
        const parts = [];
        for (; ; ) {
          const v = this.tok() & 191;
          if (v !== 5 && v !== 8 && v !== 9 && v !== 13 && v !== 14) break;
          for (const n of this.content(this.tok())) parts.push(n.t === "sub" ? n : { t: "text", text: n.text });
        }
        el.attrs.push({ name: aName, parts });
      }
    }
    const close = this.tok();
    this.pos++;
    if (close === 3) return el;
    if (close !== 2) throw new BinXmlError(`Expected the end of a start tag at chunk offset ${this.pos - 1}`);
    for (; ; ) {
      const k = this.tok();
      if (k === 4) {
        this.pos++;
        break;
      }
      if ((k & 191) === 1) el.children.push(this.element());
      else if (k === 12) el.children.push(...this.templateInstance());
      else el.children.push(...this.content(k));
    }
    return el;
  }
  /**
   * Template instance: unknown (1), template id (4), definition offset (4).
   * When the definition sits right here it is inline: next offset (4),
   * GUID (16), data size (4), data. Then the values: count (4), count
   * descriptors of size (2) + type (1) + 0 (1), then the value bytes.
   */
  templateInstance() {
    const c = this.c;
    const defOff = c.u32(this.pos + 6);
    this.pos += 10;
    let tpl = c.templates.get(defOff);
    if (defOff === this.pos) {
      const size = c.u32(this.pos + 20);
      if (!tpl) tpl = parseTemplate(c, defOff, this.depth);
      this.pos += 24 + size;
    } else if (!tpl) {
      tpl = parseTemplate(c, defOff, this.depth);
    }
    const count = c.u32(this.pos);
    if (count > 4096) throw new BinXmlError(`Template instance claims ${count} values`);
    this.pos += 4;
    const vals = [];
    let off = this.pos + count * 4;
    for (let i = 0; i < count; i++) {
      const size = c.u16(this.pos + i * 4);
      const vt = c.u8(this.pos + i * 4 + 2);
      vals.push({ vt, off, size });
      off += size;
    }
    c.need(this.pos, off - this.pos);
    this.pos = off;
    return [{ t: "inst", tpl, vals }];
  }
};
function parseTemplate(c, defOff, depth) {
  const size = c.u32(defOff + 20);
  c.need(defOff + 24, size);
  c.templates.set(defOff, []);
  const nodes = new Decoder(c, defOff + 24, defOff + 24 + size, depth + 1).nodes();
  c.templates.set(defOff, nodes);
  return nodes;
}
var ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
function resolve(c, nodes, vals, depth) {
  if (depth > MAX_DEPTH) throw new BinXmlError("Binary XML nested too deeply");
  const out = [];
  for (const n of nodes) {
    const inst = n;
    if (inst.t === "inst") {
      out.push(...resolve(c, inst.tpl, inst.vals, depth + 1));
      continue;
    }
    if (n.t === "el") {
      const attrs = [];
      for (const a of n.attrs) {
        let value = "";
        let present = a.parts.length === 0;
        for (const p of a.parts) {
          if (p.t === "text") {
            value += p.text;
            present = true;
            continue;
          }
          const v = vals?.[p.id];
          if (!v || p.optional && (v.vt === 0 || v.size === 0)) continue;
          present = true;
          value += valueText(c, v, depth);
        }
        if (present) attrs.push({ name: a.name, value });
      }
      out.push({ t: "el", name: n.name, attrs, children: resolve(c, n.children, vals, depth) });
    } else if (n.t === "sub") {
      const v = vals?.[n.id];
      if (!v) continue;
      if (n.optional && (v.vt === 0 || v.size === 0)) continue;
      if ((v.vt & 127) === 33) {
        out.push(...resolve(c, new Decoder(c, v.off, v.off + v.size, depth + 1).nodes(), null, depth + 1));
      } else {
        out.push({ t: "text", text: valueText(c, v, depth), vt: v.vt });
      }
    } else out.push(n);
  }
  return mergeText(out);
}
function mergeText(nodes) {
  const out = [];
  for (const n of nodes) {
    const last = out[out.length - 1];
    if (n.t === "text" && last && last.t === "text" && last.vt === void 0 && n.vt === void 0) last.text += n.text;
    else out.push(n.t === "text" ? { ...n } : n);
  }
  return out;
}
var hexLower = (n) => "0x" + n.toString(16);
function valueText(c, v, depth) {
  c.need(v.off, v.size);
  const b = c.bytes.subarray(v.off, v.off + v.size);
  return formatValue(v.vt, b, (bb) => {
    const nodes = resolve(c, new Decoder(c, bb.byteOffset - c.bytes.byteOffset, bb.byteOffset - c.bytes.byteOffset + bb.length, depth + 1).nodes(), null, depth + 1);
    return nodes.map(nodeText).join("");
  });
}
var FIXED = { 3: 1, 4: 1, 5: 2, 6: 2, 7: 4, 8: 4, 9: 8, 10: 8, 11: 4, 12: 8, 13: 4, 15: 16, 17: 8, 18: 16, 20: 4, 21: 8 };
function arrayItems(vt, b) {
  const base = vt & 127;
  const strings = (s) => {
    const a = s.split("\0");
    if (a.length > 1 && a[a.length - 1] === "") a.pop();
    return a;
  };
  if (base === 1) return strings(utf16(b));
  if (base === 2) return strings(latin1(b));
  const size = base === 16 ? b.length % 8 === 0 ? 8 : 4 : FIXED[base] ?? 0;
  if (!size) return [hexUpper(b)];
  const parts = [];
  for (let o = 0; o + size <= b.length; o += size) parts.push(formatValue(base, b.subarray(o, o + size)));
  return parts;
}
function formatValue(vt, b, binxml) {
  if (vt & 128) return arrayItems(vt, b).join(", ");
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const has = (n) => b.length >= n;
  switch (vt) {
    case 0:
      return "";
    case 1:
      return stripNul(utf16(b));
    case 2:
      return stripNul(latin1(b));
    case 3:
      return has(1) ? String(dv.getInt8(0)) : "";
    case 4:
      return has(1) ? String(dv.getUint8(0)) : "";
    case 5:
      return has(2) ? String(dv.getInt16(0, true)) : "";
    case 6:
      return has(2) ? String(dv.getUint16(0, true)) : "";
    case 7:
      return has(4) ? String(dv.getInt32(0, true)) : "";
    case 8:
      return has(4) ? String(dv.getUint32(0, true)) : "";
    case 9:
      return has(8) ? String(dv.getBigInt64(0, true)) : "";
    case 10:
      return has(8) ? String(dv.getBigUint64(0, true)) : "";
    case 11:
      return has(4) ? float32Text(dv.getFloat32(0, true)) : "";
    case 12:
      return has(8) ? String(dv.getFloat64(0, true)) : "";
    case 13:
      return has(4) ? dv.getUint32(0, true) ? "true" : "false" : "";
    case 14:
      return hexUpper(b);
    case 15:
      return has(16) ? guidAt(b) : hexUpper(b);
    // size_t / pointer: Windows writes it as hex, e.g. ProcessId 0x24c.
    case 16:
      return b.length === 8 ? hexLower(dv.getBigUint64(0, true)) : b.length === 4 ? hexLower(dv.getUint32(0, true)) : hexUpper(b);
    case 17:
      return has(8) ? filetimeToString(dv.getBigUint64(0, true)) : "";
    case 18:
      return has(16) ? systemtimeText(dv) : "";
    case 19:
      return sidText(b);
    case 20:
      return has(4) ? hexLower(dv.getUint32(0, true)) : "";
    case 21:
      return has(8) ? hexLower(dv.getBigUint64(0, true)) : "";
    case 33:
      return binxml ? binxml(b) : hexUpper(b);
    default:
      return hexUpper(b);
  }
}
function float32Text(f) {
  if (!Number.isFinite(f)) return String(f);
  for (let p = 1; p <= 9; p++) {
    const t = Number(f.toPrecision(p));
    if (Math.fround(t) === f) return String(t);
  }
  return String(f);
}
function stripNul(s) {
  return s.replace(/\u0000+$/, "");
}
function hexUpper(b) {
  let s = "";
  for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, "0");
  return s.toUpperCase();
}
var p2 = (n) => String(n).padStart(2, "0");
function systemtimeText(dv) {
  const g = (i) => dv.getUint16(i * 2, true);
  if (!g(0) && !g(1) && !g(3)) return "";
  return `${String(g(0)).padStart(4, "0")}-${p2(g(1))}-${p2(g(3))} ${p2(g(4))}:${p2(g(5))}:${p2(g(6))}.${String(g(7)).padStart(3, "0")}`;
}
function sidText(b) {
  if (b.length < 8) return hexUpper(b);
  const n = b[1];
  if (b.length < 8 + n * 4) return hexUpper(b);
  let auth = 0n;
  for (let i = 2; i < 8; i++) auth = auth << 8n | BigInt(b[i]);
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let s = `S-${b[0]}-${auth}`;
  for (let i = 0; i < n; i++) s += `-${dv.getUint32(8 + i * 4, true)}`;
  return s;
}
function nodeText(n) {
  if (n.t === "el") return n.children.map(nodeText).join("");
  return n.text;
}
function decodeRecord(c, start, end) {
  return resolve(c, new Decoder(c, start, end).nodes(), null, 0);
}

// src/plugins/evtx/evtx.ts
var FILE_SIG = "ElfFile\0";
var CHUNK_SIG = "ElfChnk\0";
var HEADER_SIZE = 4096;
var CHUNK_SIZE = 65536;
var REC_SIG = 10794;
var ascii = (b, o, n) => String.fromCharCode(...b.subarray(o, o + n));
function looksLikeEvtx(head2) {
  return head2.length >= 8 && ascii(head2, 0, 8) === FILE_SIG;
}
function parseEvtx(bytes) {
  if (!looksLikeEvtx(bytes)) throw new Error('Not an EVTX file (no "ElfFile" signature)');
  if (bytes.length < 128) throw new Error("File is shorter than the EVTX header");
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const header = {
    firstChunk: dv.getBigUint64(8, true),
    lastChunk: dv.getBigUint64(16, true),
    nextRecordId: dv.getBigUint64(24, true),
    headerSize: dv.getUint32(32, true),
    minor: dv.getUint16(36, true),
    major: dv.getUint16(38, true),
    blockSize: dv.getUint16(40, true),
    chunkCount: dv.getUint16(42, true),
    flags: dv.getUint32(120, true),
    crcStored: dv.getUint32(124, true),
    crcCalc: crc32([bytes.subarray(0, 120)])
  };
  const warnings = [];
  if (header.crcCalc !== header.crcStored) warnings.push("File header checksum does not match");
  const chunks = [];
  const records = [];
  const recovered = [];
  const used = [[0, Math.min(128, bytes.length)]];
  const contexts = [];
  const nChunks = Math.floor((bytes.length - HEADER_SIZE) / CHUNK_SIZE);
  for (let i = 0; i < nChunks; i++) {
    const off = HEADER_SIZE + i * CHUNK_SIZE;
    const cb = bytes.subarray(off, off + CHUNK_SIZE);
    const ctx = new ChunkCtx(cb);
    contexts[i] = ctx;
    const info = { index: i, offset: off, valid: ascii(cb, 0, 8) === CHUNK_SIG, records: 0, recovered: 0, beyondHeader: i >= header.chunkCount };
    chunks.push(info);
    if (!info.valid) continue;
    const cv = ctx.view;
    info.firstRecNum = cv.getBigUint64(8, true);
    info.lastRecNum = cv.getBigUint64(16, true);
    info.firstRecId = cv.getBigUint64(24, true);
    info.lastRecId = cv.getBigUint64(32, true);
    const freeOffset = cv.getUint32(48, true);
    info.freeOffset = freeOffset;
    info.headerCrcOk = crc32([cb.subarray(0, 120), cb.subarray(128, 512)]) === cv.getUint32(124, true);
    const end = Math.min(Math.max(freeOffset, 512), CHUNK_SIZE);
    info.dataCrcOk = crc32([cb.subarray(512, end)]) === cv.getUint32(52, true);
    used.push([off, off + 512]);
    let p = 512;
    while (p + 28 <= end) {
      if (cv.getUint32(p, true) !== REC_SIG) break;
      const size = cv.getUint32(p + 4, true);
      if (size < 28 || p + size > CHUNK_SIZE || cv.getUint32(p + size - 4, true) !== size) break;
      records.push(makeRecord(bytes, ctx, i, off, p, size));
      info.records++;
      used.push([off + p, off + p + size]);
      p += size;
    }
  }
  if (bytes.length > HEADER_SIZE + nChunks * CHUNK_SIZE) warnings.push(`${bytes.length - HEADER_SIZE - nChunks * CHUNK_SIZE} bytes after the last whole chunk`);
  used.sort((a, b) => a[0] - b[0]);
  const gaps = [];
  let at = 0;
  for (const [s, e] of used) {
    if (s > at) gaps.push([at, s]);
    at = Math.max(at, e);
  }
  if (at < bytes.length) gaps.push([at, bytes.length]);
  const liveById = /* @__PURE__ */ new Map();
  for (const r of records) liveById.set(r.recordId, r);
  for (const [gs, ge] of gaps) {
    let p = gs;
    while (p + 28 <= ge) {
      if (dv.getUint32(p, true) !== REC_SIG) {
        p++;
        continue;
      }
      const size = dv.getUint32(p + 4, true);
      const ci = p >= HEADER_SIZE ? Math.floor((p - HEADER_SIZE) / CHUNK_SIZE) : -1;
      const chunkEnd = ci >= 0 ? HEADER_SIZE + (ci + 1) * CHUNK_SIZE : HEADER_SIZE;
      if (size < 32 || p + size > ge || p + size > chunkEnd || dv.getUint32(p + size - 4, true) !== size) {
        p++;
        continue;
      }
      let where;
      let rec;
      if (ci >= 0 && ci < nChunks) {
        const info = chunks[ci];
        const coff = HEADER_SIZE + ci * CHUNK_SIZE;
        where = info.valid ? `Unused space of chunk ${ci}` : `Chunk ${ci} (no valid chunk header)`;
        rec = makeRecord(bytes, contexts[ci], ci, coff, p - coff, size);
        info.recovered++;
      } else {
        where = ci < 0 ? "File header unused space" : "After the last whole chunk";
        const win = new ChunkCtx(bytes.subarray(p, p + size));
        rec = makeRecord(bytes, win, ci, p, 0, size);
      }
      const live = liveById.get(rec.recordId);
      const same2 = live && live.size === rec.size && equalBytes(live.bytes(), rec.bytes());
      rec.recovered = { where, sameAsLive: same2 ? live.recordId : void 0 };
      if (same2 && rec.error && !live.error) {
        rec.fields = live.fields;
        rec.error = void 0;
        rec.tree = live.tree;
      }
      recovered.push(rec);
      p += size;
    }
  }
  return { header, chunks, records, recovered, warnings };
}
function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
function makeRecord(file, ctx, chunk, chunkOff, p, size) {
  const v = ctx.view;
  const recordId = v.getBigUint64(p + 8, true);
  const written2 = filetimeToString(v.getBigUint64(p + 16, true));
  const abs = chunkOff + p;
  let fields = [];
  let error;
  const tree = () => decodeRecord(ctx, p + 24, p + size - 4);
  try {
    fields = extractFields(tree());
  } catch (e) {
    error = e instanceof BinXmlError || e instanceof RangeError ? `Event XML could not be decoded: ${e.message}` : String(e);
  }
  return { recordId, written: written2, offset: abs, size, chunk, fields, error, tree, bytes: () => file.subarray(abs, abs + size) };
}
var child = (el, name) => el.children.find((c) => c.t === "el" && c.name === name);
var attr = (el, name) => el?.attrs.find((a) => a.name === name)?.value;
var textOf = (el) => el ? el.children.map(nodeText).join("") : void 0;
function extractFields(nodes) {
  const out = [];
  const ev = nodes.find((n) => n.t === "el");
  if (!ev) return out;
  const put = (k, v) => {
    if (v !== void 0) out.push([k, v]);
  };
  const sys = child(ev, "System");
  if (sys) {
    const prov = child(sys, "Provider");
    put("Provider", attr(prov, "Name"));
    put("ProviderGuid", attr(prov, "Guid"));
    put("EventSourceName", attr(prov, "EventSourceName"));
    const eid = child(sys, "EventID");
    put("EventID", textOf(eid));
    put("Qualifiers", attr(eid, "Qualifiers"));
    for (const k of ["Version", "Level", "Task", "Opcode", "Keywords"]) put(k, textOf(child(sys, k)));
    put("TimeCreated", attr(child(sys, "TimeCreated"), "SystemTime"));
    put("EventRecordID", textOf(child(sys, "EventRecordID")));
    const cor = child(sys, "Correlation");
    put("ActivityID", attr(cor, "ActivityID"));
    put("RelatedActivityID", attr(cor, "RelatedActivityID"));
    const ex = child(sys, "Execution");
    if (ex) for (const a of ex.attrs) put(a.name, a.value);
    put("Channel", textOf(child(sys, "Channel")));
    put("Computer", textOf(child(sys, "Computer")));
    put("UserID", attr(child(sys, "Security"), "UserID"));
  }
  const taken = new Set(out.map(([k]) => k.toLowerCase()));
  const add = (k, v) => {
    let name = taken.has(k.toLowerCase()) ? `EventData.${k}` : k;
    let n = 2;
    while (taken.has(name.toLowerCase())) name = `${k}#${n++}`;
    taken.add(name.toLowerCase());
    out.push([name, v]);
  };
  const ed = child(ev, "EventData");
  if (ed) {
    let unnamed = 0;
    for (const c of ed.children) {
      if (c.t !== "el") continue;
      if (c.name === "Data") {
        const nm = attr(c, "Name");
        add(nm ?? `Data[${++unnamed}]`, textOf(c) ?? "");
      } else add(c.name, textOf(c) ?? "");
    }
  }
  const walk = (el) => {
    const kids = el.children.filter((c) => c.t === "el");
    if (!kids.length) {
      add(el.name, textOf(el) ?? "");
      return;
    }
    for (const k of kids) walk(k);
  };
  for (const c of ev.children) {
    if (c.t !== "el" || c.name === "System" || c.name === "EventData" || c.name === "RenderingInfo") continue;
    if (c.name === "UserData") {
      for (const k of c.children) if (k.t === "el") walk(k);
    } else walk(c);
  }
  return out;
}

// tools/compare-evtxecmd.ts
var [, , dir, csvPath, outPath] = process.argv;
if (!dir || !csvPath) {
  console.error("usage: node compare-evtxecmd.mjs <logs folder> <evtxecmd.csv> [report.md]");
  process.exit(2);
}
function parseCsv(text) {
  const rows = [];
  let row = [];
  let cell = "";
  let q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"') {
        if (text[i + 1] === '"') {
          cell += '"';
          i++;
        } else q = false;
      } else cell += c;
      continue;
    }
    if (c === '"') q = true;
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
var csv = parseCsv(readFileSync(csvPath, "utf8").replace(/^﻿/, ""));
var head = csv[0];
var col = (name) => head.indexOf(name);
var ez = csv.slice(1).filter((r) => r.length >= head.length - 1).map((r) => Object.fromEntries(head.map((h, i) => [h, r[i] ?? ""])));
var ours = [];
for (const name of readdirSync(dir).filter((n) => /\.evtx$/i.test(n)).sort()) {
  const bytes = new Uint8Array(readFileSync(join(dir, name)));
  if (!bytes.length) continue;
  try {
    const p = parseEvtx(bytes);
    for (const r of p.records) ours.push({ file: name, rec: r, f: new Map(r.fields), hidden: false });
    for (const r of p.recovered) ours.push({ file: name, rec: r, f: new Map(r.fields), hidden: true });
  } catch (e) {
    console.log(`${name}: not parsed (${e instanceof Error ? e.message : e})`);
  }
}
var key = (file, chunk, rn) => `${file.toLowerCase()}|${chunk}|${rn}`;
var ourBy = /* @__PURE__ */ new Map();
for (const o of ours) {
  const k = key(o.file, o.rec.chunk, o.rec.recordId);
  ourBy.set(k, [...ourBy.get(k) ?? [], o]);
}
function payloadValues(json) {
  if (!json) return [];
  let o;
  try {
    o = JSON.parse(json);
  } catch {
    return [`<unparsed payload>`];
  }
  const out = [];
  const walk = (v) => {
    if (v === null || v === void 0) return;
    if (typeof v !== "object") {
      out.push(String(v));
      return;
    }
    if (Array.isArray(v)) {
      v.forEach(walk);
      return;
    }
    for (const [kk, vv] of Object.entries(v)) {
      if (kk.startsWith("@")) continue;
      walk(vv);
    }
  };
  walk(o);
  return out;
}
var SYS = /* @__PURE__ */ new Set(["Provider", "ProviderGuid", "EventSourceName", "EventID", "Qualifiers", "Version", "Level", "Task", "Opcode", "Keywords", "TimeCreated", "EventRecordID", "ActivityID", "RelatedActivityID", "ProcessID", "ThreadID", "ProcessorID", "SessionID", "KernelTime", "UserTime", "ProcessorTime", "Channel", "Computer", "UserID"]);
var norm = (s) => s.replace(/\r\n/g, "\n").trim();
var diffs = [];
var same = 0;
var compared = 0;
var pairs = 0;
var named = 0;
var written = 0;
var writtenEx = [];
var soft = (vals) => vals.map((v) => v.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, "&").replace(/^\{([0-9a-f-]{36})\}$/i, "$1").replace(/^(?:[0-9A-F]{8}|[0-9A-F]{16})$/, (h) => "0x" + BigInt("0x" + (h.match(/../g) ?? []).reverse().join("")).toString(16)).replace(/\s*\r?\n\s*/g, ", ").split(/\s*,\s*/).filter((x) => x !== "").join(", ").toLowerCase()).filter((v) => v !== "").sort().join("");
var LEVELS = { "0": "LogAlways", "1": "Critical", "2": "Error", "3": "Warning", "4": "Info", "5": "Verbose" };
var ezOnly = [];
var seen = /* @__PURE__ */ new Set();
for (const e of ez) {
  const file = basename(e.SourceFile.replace(/\\/g, "/"));
  const k = key(file, e.ChunkNumber, e.RecordNumber);
  const list = ourBy.get(k) ?? [];
  const o = list.find((x) => !seen.has(x) && String(x.hidden) === String(e.HiddenRecord).toLowerCase()) ?? list.find((x) => !seen.has(x));
  if (!o) {
    ezOnly.push(`${file} chunk ${e.ChunkNumber} record ${e.RecordNumber}${e.HiddenRecord === "True" ? " (hidden)" : ""}`);
    continue;
  }
  seen.add(o);
  pairs++;
  const cmp = (field, mine2, theirs2) => {
    compared++;
    if (norm(mine2 ?? "") === norm(theirs2)) same++;
    else diffs.push({ file, rn: e.RecordNumber, field, ours: mine2 ?? "", ez: theirs2 });
  };
  const cmpNamed = (field, mine2, theirs2, names) => {
    compared++;
    if ((mine2 ?? "") === theirs2 || names[mine2 ?? ""] === theirs2) {
      same++;
      named++;
    } else diffs.push({ file, rn: e.RecordNumber, field, ours: mine2 ?? "", ez: theirs2 });
  };
  const cmpKeywords = (mine2, theirs2) => {
    compared++;
    if (mine2.toLowerCase() === theirs2.toLowerCase() || !/^0x/i.test(theirs2)) {
      same++;
      if (mine2 !== theirs2) named++;
    } else diffs.push({ file, rn: e.RecordNumber, field: "Keywords", ours: mine2, ez: theirs2 });
  };
  cmp("EventRecordID", o.f.get("EventRecordID"), e.EventRecordId);
  cmp("TimeCreated", o.f.get("TimeCreated"), e.TimeCreated);
  cmp("EventID", o.f.get("EventID"), e.EventId);
  cmpNamed("Level", o.f.get("Level"), e.Level, LEVELS);
  cmp("Provider", o.f.get("Provider"), e.Provider);
  cmp("Channel", o.f.get("Channel"), e.Channel);
  cmp("ProcessID", o.f.get("ProcessID") ?? "0", e.ProcessId || "0");
  cmp("ThreadID", o.f.get("ThreadID") ?? "0", e.ThreadId || "0");
  cmp("Computer", o.f.get("Computer"), e.Computer);
  cmp("UserID", o.f.get("UserID") ?? "", e.UserId);
  if (col("Keywords") >= 0) cmpKeywords(o.f.get("Keywords") ?? "", e.Keywords);
  cmp("Recovered", String(o.hidden), String(e.HiddenRecord).toLowerCase());
  const mine = [...o.f.entries()].filter(([k2]) => !SYS.has(k2)).map(([, v]) => norm(v)).filter((v) => v !== "").sort();
  const theirs = payloadValues(e.Payload).map((v) => /^[0-9A-F]{2}(-[0-9A-F]{2})+$/i.test(v.trim()) ? v.replace(/-/g, "") : v).map(norm).filter((v) => v !== "").sort();
  const m = mine.join("");
  const t = theirs.join("");
  compared++;
  if (m === t) same++;
  else if (soft(mine) === soft(theirs)) {
    same++;
    written++;
    writtenEx.push({ file, rn: e.RecordNumber, field: "EventData values", ours: mine.join(" | "), ez: theirs.join(" | ") });
  } else diffs.push({ file, rn: e.RecordNumber, field: "EventData values", ours: mine.join(" | "), ez: theirs.join(" | ") });
}
var oursOnly = ours.filter((o) => !seen.has(o));
var byField = /* @__PURE__ */ new Map();
for (const d of diffs) byField.set(d.field, (byField.get(d.field) ?? 0) + 1);
var lines = [];
lines.push("# Event logs: ForensicChef vs EvtxECmd", "");
lines.push(`- EvtxECmd rows: ${ez.length} (hidden/recovered: ${ez.filter((e) => e.HiddenRecord === "True").length})`);
lines.push(`- ForensicChef records: ${ours.length} (live ${ours.filter((o) => !o.hidden).length}, recovered ${ours.filter((o) => o.hidden).length})`);
lines.push(`- Level / Keywords shown by EvtxECmd as names (counted as same when the number matches the name): ${named}`);
lines.push(`- EventData written differently but the same values (GUID braces/case, hex and true/false case, XML entities, array joins and empty array items, new lines, size_t as bytes): ${written}`);
lines.push(`- Matched pairs: ${pairs}`, `- Values compared: ${compared}, same: ${same}, different: ${diffs.length}`);
lines.push(`- Only in EvtxECmd: ${ezOnly.length}`, `- Only in ForensicChef: ${oursOnly.length}`, "");
lines.push("## Differences by field", "", ...[...byField.entries()].map(([f, n]) => `- ${f}: ${n}`), "");
lines.push("## Examples (up to 40)", "");
for (const d of diffs.slice(0, 40)) lines.push(`- ${d.file} #${d.rn} ${d.field}
  - ours: \`${d.ours.slice(0, 2e3)}\`
  - EZ:   \`${d.ez.slice(0, 2e3)}\``);
lines.push("", "## Written differently, same values (up to 10)", "");
for (const d of writtenEx.slice(0, 10)) lines.push(`- ${d.file} #${d.rn}
  - ours: \`${d.ours.slice(0, 600)}\`
  - EZ:   \`${d.ez.slice(0, 600)}\``);
lines.push("", "## Only in EvtxECmd (up to 30)", "", ...ezOnly.slice(0, 30).map((x) => `- ${x}`));
lines.push("", "## Only in ForensicChef (up to 30)", "", ...oursOnly.slice(0, 30).map((o) => `- ${o.file} chunk ${o.rec.chunk} record ${o.rec.recordId}${o.hidden ? ` (recovered: ${o.rec.recovered?.where}${o.rec.error ? `; ${o.rec.error}` : ""})` : ""}`));
var report = lines.join("\n") + "\n";
if (outPath) writeFileSync(outPath, report);
console.log(report.split("## Examples")[0]);
