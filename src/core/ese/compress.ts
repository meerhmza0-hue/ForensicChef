/**
 * Decompression used inside ESE databases (Windows 8 and later).
 * The first byte of a compressed value says which scheme was used:
 *   (byte >> 3) == 1  7-bit packed ASCII
 *   (byte >> 3) == 2  7-bit packed UTF-16 (each 7-bit unit widened to 2 bytes)
 *   (byte >> 3) == 3  Xpress (plain LZ77, MS-XCA 2.3), after a 3-byte header
 * Input is never modified; output is a new array.
 */

export const SCHEME_NAMES: Record<number, string> = {
  1: '7-bit ASCII',
  2: '7-bit Unicode',
  3: 'Xpress',
  4: 'Scrub',
  5: 'Xpress9',
  6: 'Xpress10',
};

export class UnsupportedCompression extends Error {}

export function compressionScheme(b: Uint8Array): number {
  return b.length ? b[0] >> 3 : 0;
}

export function decompress(b: Uint8Array): Uint8Array {
  const scheme = compressionScheme(b);
  if (scheme === 1) return sevenBit(b.subarray(1), false);
  if (scheme === 2) return sevenBit(b.subarray(1), true);
  if (scheme === 3) return xpress(b.subarray(3), b.length >= 3 ? b[1] | (b[2] << 8) : 0);
  if (scheme >= 4) throw new UnsupportedCompression(`compression "${SCHEME_NAMES[scheme] ?? scheme}" is not supported`);
  return b;
}

/** Unpack 7-bit units stored least significant bit first. */
function sevenBit(src: Uint8Array, wide: boolean): Uint8Array {
  const count = Math.floor((src.length * 8) / 7);
  const out = new Uint8Array(wide ? count * 2 : count);
  let acc = 0;
  let bits = 0;
  let n = 0;
  for (let i = 0; i < src.length && n < count; i++) {
    acc |= src[i] << bits;
    bits += 8;
    while (bits >= 7 && n < count) {
      const v = acc & 0x7f;
      acc >>>= 7;
      bits -= 7;
      if (wide) {
        out[n * 2] = v;
        out[n * 2 + 1] = 0;
      } else out[n] = v;
      n++;
    }
  }
  return out;
}

/** LZXPRESS plain LZ77 (MS-XCA section 2.4). */
export function xpress(src: Uint8Array, sizeHint = 0): Uint8Array {
  let out = new Uint8Array(Math.max(sizeHint, src.length * 2, 64));
  let op = 0;
  let ip = 0;
  let flags = 0;
  let flagCount = 0;
  let nibbleIndex = -1;
  const grow = (need: number) => {
    if (op + need <= out.length) return;
    const n = new Uint8Array(Math.max(out.length * 2, op + need));
    n.set(out.subarray(0, op));
    out = n;
  };
  while (ip < src.length) {
    if (flagCount === 0) {
      if (ip + 4 > src.length) break;
      flags = (src[ip] | (src[ip + 1] << 8) | (src[ip + 2] << 16) | (src[ip + 3] << 24)) >>> 0;
      ip += 4;
      flagCount = 32;
    }
    flagCount--;
    if (((flags >>> flagCount) & 1) === 0) {
      if (ip >= src.length) break;
      grow(1);
      out[op++] = src[ip++];
      continue;
    }
    if (ip + 2 > src.length) break;
    const m = src[ip] | (src[ip + 1] << 8);
    ip += 2;
    const offset = (m >> 3) + 1;
    let length = m & 7;
    if (length === 7) {
      if (nibbleIndex < 0) {
        if (ip >= src.length) break;
        nibbleIndex = ip;
        length = src[ip++] & 0x0f;
      } else {
        length = src[nibbleIndex] >> 4;
        nibbleIndex = -1;
      }
      if (length === 15) {
        if (ip >= src.length) break;
        length = src[ip++];
        if (length === 255) {
          if (ip + 2 > src.length) break;
          length = src[ip] | (src[ip + 1] << 8);
          ip += 2;
          if (length === 0) {
            if (ip + 4 > src.length) break;
            length = (src[ip] | (src[ip + 1] << 8) | (src[ip + 2] << 16) | (src[ip + 3] << 24)) >>> 0;
            ip += 4;
          }
          if (length < 15 + 7) throw new Error('Xpress: bad match length');
          length -= 15 + 7;
        }
        length += 15;
      }
      length += 7;
    }
    length += 3;
    if (offset > op) throw new Error('Xpress: match before start of output');
    grow(length);
    for (let i = 0; i < length; i++, op++) out[op] = out[op - offset];
  }
  return out.slice(0, op);
}
