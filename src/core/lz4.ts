/**
 * LZ4 block decoder (the raw block format, not the LZ4 frame format), as used by
 * systemd-journald for LZ4-compressed DATA objects: an 8-byte little-endian
 * uncompressed size followed by one LZ4 block.
 */
export function lz4Block(src: Uint8Array, outLen: number): Uint8Array {
  const out = new Uint8Array(outLen);
  let s = 0;
  let d = 0;
  const bad = (why: string): never => { throw new Error(`lz4: ${why} at input ${s}`); };
  while (s < src.length) {
    const token = src[s++];
    let lit = token >>> 4;
    if (lit === 15) {
      let b: number;
      do { if (s >= src.length) bad('truncated literal length'); b = src[s++]; lit += b; } while (b === 255);
    }
    if (s + lit > src.length) bad('literals past end of input');
    if (d + lit > outLen) bad('literals past declared size');
    out.set(src.subarray(s, s + lit), d);
    s += lit;
    d += lit;
    if (s >= src.length) break; // the last sequence carries literals only
    if (s + 2 > src.length) bad('truncated match offset');
    const off = src[s] | (src[s + 1] << 8);
    s += 2;
    if (off === 0 || off > d) bad(`invalid match offset ${off}`);
    let len = token & 15;
    if (len === 15) {
      let b: number;
      do { if (s >= src.length) bad('truncated match length'); b = src[s++]; len += b; } while (b === 255);
    }
    len += 4;
    if (d + len > outLen) bad('match past declared size');
    // Byte-by-byte on purpose: matches may overlap their own output (e.g. offset 1 = run of one byte).
    for (let k = 0; k < len; k++, d++) out[d] = out[d - off];
  }
  if (d !== outLen) bad(`produced ${d} of ${outLen} bytes`);
  return out;
}

/** systemd's LZ4 blob: le64 uncompressed size + LZ4 block. */
export function systemdLz4(blob: Uint8Array, maxOut = 64 << 20): Uint8Array {
  if (blob.length < 8) throw new Error('lz4: blob shorter than its size header');
  const dv = new DataView(blob.buffer, blob.byteOffset, 8);
  const size = dv.getUint32(0, true) + dv.getUint32(4, true) * 2 ** 32;
  if (size > maxOut) throw new Error(`lz4: declared size ${size} exceeds limit`);
  return lz4Block(blob.subarray(8), size);
}
