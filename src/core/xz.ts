/**
 * Minimal XZ decoder: .xz container with LZMA2 filter (what systemd-journald and most
 * Linux tooling emit). No BCJ/delta filters. Integrity checks (CRC32/CRC64/SHA-256) are
 * skipped, not verified — this decodes evidence for display, it does not vouch for it.
 * Structure follows the public-domain LZMA SDK reference decoder (LzmaSpec).
 */

const BIT_MODEL_TOTAL = 1 << 11;
const PROB_INIT = BIT_MODEL_TOTAL >>> 1;
const NUM_STATES = 12;
const POS_STATES_MAX = 1 << 4;
const END_POS_MODEL_INDEX = 14;
const NUM_FULL_DISTANCES = 1 << (END_POS_MODEL_INDEX >>> 1);
const NUM_ALIGN_BITS = 4;
const MATCH_MIN_LEN = 2;

class XzError extends Error {}

/** Output buffer that doubles as the LZ dictionary (we keep everything we decode). */
class Out {
  buf: Uint8Array;
  pos = 0;
  /** Start of the current dictionary; matches may not reach before it. */
  dictStart = 0;
  constructor(private max: number, hint: number) { this.buf = new Uint8Array(Math.max(1024, Math.min(hint, max))); }
  private grow(n: number) {
    if (this.pos + n > this.max) throw new XzError('xz: output exceeds limit');
    if (this.pos + n <= this.buf.length) return;
    const nb = new Uint8Array(Math.min(this.max, Math.max(this.buf.length * 2, this.pos + n)));
    nb.set(this.buf.subarray(0, this.pos));
    this.buf = nb;
  }
  put(b: number) { this.grow(1); this.buf[this.pos++] = b; }
  putBytes(src: Uint8Array) { this.grow(src.length); this.buf.set(src, this.pos); this.pos += src.length; }
  get(dist: number) { return this.buf[this.pos - dist - 1]; }
  copyMatch(dist: number, len: number) {
    if (dist + 1 > this.pos - this.dictStart) throw new XzError('xz: match distance beyond dictionary');
    this.grow(len);
    for (let k = 0; k < len; k++, this.pos++) this.buf[this.pos] = this.buf[this.pos - dist - 1];
  }
  result() { return this.buf.slice(0, this.pos); }
}

class RangeDecoder {
  range = 0xffffffff;
  code = 0;
  constructor(private src: Uint8Array, private p: number, private end: number) {
    if (src[p] !== 0) throw new XzError('xz: bad range coder init byte');
    this.p++;
    for (let i = 0; i < 4; i++) this.code = ((this.code << 8) | this.byte()) >>> 0;
    if (this.code === this.range) throw new XzError('xz: bad range coder init');
  }
  private byte() {
    if (this.p >= this.end) throw new XzError('xz: compressed chunk truncated');
    return this.src[this.p++];
  }
  private normalize() {
    if (this.range < 0x1000000) {
      this.range = (this.range << 8) >>> 0;
      this.code = ((this.code << 8) | this.byte()) >>> 0;
    }
  }
  bit(probs: Uint16Array, i: number): number {
    const p = probs[i];
    const bound = (this.range >>> 11) * p;
    let b: number;
    if (this.code < bound) {
      probs[i] = p + ((BIT_MODEL_TOTAL - p) >>> 5);
      this.range = bound;
      b = 0;
    } else {
      probs[i] = p - (p >>> 5);
      this.code -= bound;
      this.range -= bound;
      b = 1;
    }
    this.normalize();
    return b;
  }
  direct(n: number): number {
    let res = 0;
    for (; n > 0; n--) {
      this.range >>>= 1;
      let b = 0;
      if (this.code >= this.range) { this.code -= this.range; b = 1; }
      res = ((res << 1) | b) >>> 0;
      this.normalize();
    }
    return res;
  }
  tree(probs: Uint16Array, base: number, numBits: number): number {
    let m = 1;
    for (let i = 0; i < numBits; i++) m = (m << 1) + this.bit(probs, base + m);
    return m - (1 << numBits);
  }
  reverseTree(probs: Uint16Array, base: number, numBits: number): number {
    let m = 1;
    let sym = 0;
    for (let i = 0; i < numBits; i++) {
      const b = this.bit(probs, base + m);
      m = (m << 1) + b;
      sym |= b << i;
    }
    return sym;
  }
}

class LenDecoder {
  choice = new Uint16Array(2);
  low = new Uint16Array(POS_STATES_MAX << 3);
  mid = new Uint16Array(POS_STATES_MAX << 3);
  high = new Uint16Array(256);
  reset() { for (const a of [this.choice, this.low, this.mid, this.high]) a.fill(PROB_INIT); }
  decode(rc: RangeDecoder, posState: number): number {
    if (rc.bit(this.choice, 0) === 0) return rc.tree(this.low, posState << 3, 3);
    if (rc.bit(this.choice, 1) === 0) return 8 + rc.tree(this.mid, posState << 3, 3);
    return 16 + rc.tree(this.high, 0, 8);
  }
}

/** LZMA decoder state that survives across LZMA2 chunks unless a chunk resets it. */
class Lzma {
  lc = 0; lp = 0; pb = 0;
  literal = new Uint16Array(0x300);
  isMatch = new Uint16Array(NUM_STATES << 4);
  isRep = new Uint16Array(NUM_STATES);
  isRepG0 = new Uint16Array(NUM_STATES);
  isRepG1 = new Uint16Array(NUM_STATES);
  isRepG2 = new Uint16Array(NUM_STATES);
  isRep0Long = new Uint16Array(NUM_STATES << 4);
  posSlot = new Uint16Array(4 << 6);
  posDecoders = new Uint16Array(1 + NUM_FULL_DISTANCES - END_POS_MODEL_INDEX);
  align = new Uint16Array(1 << NUM_ALIGN_BITS);
  len = new LenDecoder();
  repLen = new LenDecoder();
  state = 0;
  rep = [0, 0, 0, 0];

  setProps(b: number) {
    if (b >= 9 * 5 * 5) throw new XzError('xz: bad LZMA properties');
    this.lc = b % 9; b = (b / 9) | 0;
    this.lp = b % 5;
    this.pb = (b / 5) | 0;
    if (this.lc + this.lp > 4) throw new XzError('xz: lc + lp > 4 not allowed in LZMA2');
    this.literal = new Uint16Array(0x300 << (this.lc + this.lp));
  }
  resetState() {
    for (const a of [this.literal, this.isMatch, this.isRep, this.isRepG0, this.isRepG1, this.isRepG2,
      this.isRep0Long, this.posSlot, this.posDecoders, this.align]) a.fill(PROB_INIT);
    this.len.reset();
    this.repLen.reset();
    this.state = 0;
    this.rep = [0, 0, 0, 0];
  }

  private distance(rc: RangeDecoder, len: number): number {
    const lenState = Math.min(len, 3);
    const slot = rc.tree(this.posSlot, lenState << 6, 6);
    if (slot < 4) return slot;
    const numDirect = (slot >>> 1) - 1;
    let dist = ((2 | (slot & 1)) << numDirect) >>> 0;
    if (slot < END_POS_MODEL_INDEX) {
      dist += rc.reverseTree(this.posDecoders, dist - slot, numDirect);
    } else {
      dist += rc.direct(numDirect - NUM_ALIGN_BITS) * (1 << NUM_ALIGN_BITS);
      dist += rc.reverseTree(this.align, 0, NUM_ALIGN_BITS);
    }
    return dist >>> 0;
  }

  /** Decode exactly `unpacked` bytes from one LZMA2 chunk. */
  decodeChunk(rc: RangeDecoder, out: Out, unpacked: number) {
    const target = out.pos + unpacked;
    const pbMask = (1 << this.pb) - 1;
    const lpMask = (1 << this.lp) - 1;
    let { state } = this;
    const rep = this.rep;
    while (out.pos < target) {
      // Positions are counted from the last dictionary reset, as in the reference decoder.
      const rel = out.pos - out.dictStart;
      const posState = rel & pbMask;
      if (rc.bit(this.isMatch, (state << 4) + posState) === 0) {
        const prev = rel > 0 ? out.get(0) : 0;
        const base = 0x300 * (((rel & lpMask) << this.lc) + (prev >>> (8 - this.lc)));
        let sym = 1;
        if (state >= 7) {
          let matchByte = out.get(rep[0]);
          do {
            const matchBit = (matchByte >>> 7) & 1;
            matchByte <<= 1;
            const b = rc.bit(this.literal, base + ((1 + matchBit) << 8) + sym);
            sym = (sym << 1) | b;
            if (matchBit !== b) break;
          } while (sym < 0x100);
        }
        while (sym < 0x100) sym = (sym << 1) | rc.bit(this.literal, base + sym);
        out.put(sym & 0xff);
        state = state < 4 ? 0 : state < 10 ? state - 3 : state - 6;
        continue;
      }
      let len: number;
      if (rc.bit(this.isRep, state) !== 0) {
        if (out.pos === out.dictStart) throw new XzError('xz: rep match with empty dictionary');
        if (rc.bit(this.isRepG0, state) === 0) {
          if (rc.bit(this.isRep0Long, (state << 4) + posState) === 0) {
            state = state < 7 ? 9 : 11;
            out.copyMatch(rep[0], 1);
            continue;
          }
        } else {
          let dist: number;
          if (rc.bit(this.isRepG1, state) === 0) {
            dist = rep[1];
          } else {
            if (rc.bit(this.isRepG2, state) === 0) dist = rep[2];
            else { dist = rep[3]; rep[3] = rep[2]; }
            rep[2] = rep[1];
          }
          rep[1] = rep[0];
          rep[0] = dist;
        }
        len = this.repLen.decode(rc, posState);
        state = state < 7 ? 8 : 11;
      } else {
        rep[3] = rep[2]; rep[2] = rep[1]; rep[1] = rep[0];
        len = this.len.decode(rc, posState);
        state = state < 7 ? 7 : 10;
        rep[0] = this.distance(rc, len);
        if (rep[0] === 0xffffffff) throw new XzError('xz: end marker inside LZMA2 chunk');
      }
      len += MATCH_MIN_LEN;
      if (out.pos + len > target) throw new XzError('xz: match runs past chunk size');
      out.copyMatch(rep[0], len);
    }
    this.state = state;
  }
}

function lzma2(src: Uint8Array, p: number, out: Out): number {
  const lz = new Lzma();
  let needDictReset = true;
  let needProps = true;
  for (;;) {
    if (p >= src.length) throw new XzError('xz: LZMA2 stream truncated');
    const ctrl = src[p++];
    if (ctrl === 0x00) return p;
    if (ctrl === 0x01 || ctrl === 0x02) {
      // Uncompressed chunk (0x01 also resets the dictionary).
      if (ctrl === 0x01) { out.dictStart = out.pos; needDictReset = false; needProps = true; }
      else if (needDictReset) throw new XzError('xz: missing dictionary reset');
      const size = ((src[p] << 8) | src[p + 1]) + 1;
      p += 2;
      if (p + size > src.length) throw new XzError('xz: uncompressed chunk truncated');
      out.putBytes(src.subarray(p, p + size));
      p += size;
      continue;
    }
    if (ctrl < 0x80) throw new XzError(`xz: invalid LZMA2 control byte 0x${ctrl.toString(16)}`);
    const unpacked = ((ctrl & 0x1f) << 16) + ((src[p] << 8) | src[p + 1]) + 1;
    const packed = ((src[p + 2] << 8) | src[p + 3]) + 1;
    p += 4;
    const reset = (ctrl >>> 5) & 3; // 0 none, 1 state, 2 state+props, 3 state+props+dict
    if (reset === 3) { out.dictStart = out.pos; needDictReset = false; }
    else if (needDictReset) throw new XzError('xz: missing dictionary reset');
    if (reset >= 2) { lz.setProps(src[p++]); needProps = false; }
    else if (needProps) throw new XzError('xz: missing LZMA properties');
    if (reset >= 1) lz.resetState();
    if (p + packed > src.length) throw new XzError('xz: LZMA chunk truncated');
    lz.decodeChunk(new RangeDecoder(src, p, p + packed), out, unpacked);
    p += packed;
  }
}

function varint(src: Uint8Array, p: number): [number, number] {
  let v = 0;
  for (let i = 0; i < 9; i++) {
    const b = src[p++];
    v += (b & 0x7f) * 2 ** (7 * i);
    if (!(b & 0x80)) return [v, p];
  }
  throw new XzError('xz: bad varint');
}

const CHECK_SIZE: Record<number, number> = { 0: 0, 1: 4, 4: 8, 10: 32 };

export function isXz(b: Uint8Array): boolean {
  return b.length >= 6 && b[0] === 0xfd && b[1] === 0x37 && b[2] === 0x7a && b[3] === 0x58 && b[4] === 0x5a && b[5] === 0x00;
}

/** Decode a complete .xz stream (concatenated streams and stream padding included). */
export function unxz(src: Uint8Array, maxOut = 256 << 20): Uint8Array {
  const out = new Out(maxOut, src.length * 4);
  let p = 0;
  while (p < src.length) {
    // Stream padding: zero bytes in multiples of four between streams.
    if (src[p] === 0) { p += 4; continue; }
    if (!isXz(src.subarray(p))) throw new XzError('xz: bad stream header magic');
    const checkType = src[p + 7] & 0x0f;
    const checkSize = CHECK_SIZE[checkType] ?? 4 << ((checkType - 1) / 3 | 0);
    p += 12;
    for (;;) {
      const hdr = src[p];
      if (hdr === 0x00) break; // index indicator: no more blocks
      const hdrSize = (hdr + 1) * 4;
      const flags = src[p + 1];
      let q = p + 2;
      if (flags & 0x40) q = varint(src, q)[1]; // compressed size
      if (flags & 0x80) q = varint(src, q)[1]; // uncompressed size
      const nFilters = (flags & 3) + 1;
      let lzma2Found = false;
      for (let f = 0; f < nFilters; f++) {
        let id: number, propSize: number;
        [id, q] = varint(src, q);
        [propSize, q] = varint(src, q);
        if (id === 0x21) lzma2Found = true;
        else throw new XzError(`xz: unsupported filter 0x${id.toString(16)}`);
        q += propSize;
      }
      if (!lzma2Found) throw new XzError('xz: block without LZMA2 filter');
      const dataStart = p + hdrSize;
      let end = lzma2(src, dataStart, out);
      while ((end - dataStart) % 4) end++; // block padding
      p = end + checkSize;
    }
    // Index: indicator, record count, records (unpadded + uncompressed sizes), padding, CRC32.
    let q = p + 1;
    let n: number;
    [n, q] = varint(src, q);
    for (let i = 0; i < n * 2; i++) q = varint(src, q)[1];
    while ((q - p) % 4) q++;
    q += 4;
    p = q + 12; // stream footer
  }
  return out.result();
}
