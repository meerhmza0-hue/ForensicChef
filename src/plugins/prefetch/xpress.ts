/**
 * LZ77 + Huffman ("Xpress Huffman") decompression, written from Microsoft's
 * [MS-XCA] specification, section 2.2.4. Windows 8 and later compress
 * Prefetch files this way inside a "MAM" header.
 *
 * The input is only read. Output goes to a new buffer.
 */

const BLOCK = 65536;

export class XpressError extends Error {}

/** Decompress `src` into exactly `outSize` bytes. */
export function xpressHuffmanDecompress(src: Uint8Array, outSize: number): Uint8Array {
  const out = new Uint8Array(outSize);
  let op = 0;
  let ip = 0;
  const lens = new Uint8Array(512);
  const table = new Uint16Array(1 << 15);
  const r16 = (p: number) => (p + 1 < src.length ? src[p] | (src[p + 1] << 8) : p < src.length ? src[p] : 0);

  while (op < outSize) {
    if (ip + 256 > src.length) throw new XpressError(`Compressed data ends early (needed a Huffman table at byte ${ip}, data is ${src.length} bytes)`);
    for (let i = 0; i < 256; i++) {
      lens[2 * i] = src[ip + i] & 15;
      lens[2 * i + 1] = src[ip + i] >> 4;
    }
    buildTable(lens, table);
    let pos = ip + 256;
    // NextBits holds 32 bits; ExtraBits counts how many beyond the first 16 are valid.
    let next = ((r16(pos) << 16) | r16(pos + 2)) >>> 0;
    pos += 4;
    let extra = 16;
    const blockEnd = Math.min(op + BLOCK, outSize);

    const consume = (n: number) => {
      if (n === 0) return;
      next = (next << n) >>> 0;
      extra -= n;
      if (extra < 0) {
        next = (next | (r16(pos) << -extra)) >>> 0;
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
        if (pos >= src.length) throw new XpressError('Compressed data ends inside a match length');
        mlen = src[pos++];
        if (mlen === 255) {
          if (pos + 2 > src.length) throw new XpressError('Compressed data ends inside a match length');
          mlen = src[pos] | (src[pos + 1] << 8);
          pos += 2;
          if (mlen === 0) {
            if (pos + 4 > src.length) throw new XpressError('Compressed data ends inside a match length');
            mlen = (src[pos] | (src[pos + 1] << 8) | (src[pos + 2] << 16) | (src[pos + 3] << 24)) >>> 0;
            pos += 4;
          }
          if (mlen < 15) throw new XpressError(`Invalid match length at output byte ${op}`);
          mlen -= 15;
        }
        mlen += 15;
      }
      mlen += 3;
      const off = (obits ? next >>> (32 - obits) : 0) + (1 << obits);
      consume(obits);
      if (off > op) throw new XpressError(`Match points before the start of the output (offset ${off} at byte ${op})`);
      const end = Math.min(op + mlen, outSize);
      for (; op < end; op++) out[op] = out[op - off];
    }
    // The next block's Huffman table starts where the next 16-bit read would be.
    ip = pos;
  }
  return out;
}

/** Canonical Huffman decoding table indexed by the next 15 bits. */
function buildTable(lens: Uint8Array, table: Uint16Array) {
  table.fill(0);
  let code = 0;
  let any = false;
  for (let bits = 1; bits <= 15; bits++) {
    for (let sym = 0; sym < 512; sym++) {
      if (lens[sym] !== bits) continue;
      any = true;
      const span = 1 << (15 - bits);
      const start = code << (15 - bits);
      if (start + span > table.length) throw new XpressError('Invalid Huffman table (codes overflow)');
      table.fill(sym, start, start + span);
      code++;
    }
    code <<= 1;
  }
  if (!any) throw new XpressError('Empty Huffman table');
}

/** CRC-32 (IEEE, as used by the MAM header variant with a checksum). */
let CRC_T: Uint32Array | undefined;
export function crc32(parts: Uint8Array[]): number {
  if (!CRC_T) {
    CRC_T = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      CRC_T[n] = c >>> 0;
    }
  }
  let c = 0xffffffff;
  for (const b of parts) for (let i = 0; i < b.length; i++) c = CRC_T[(c ^ b[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
