/**
 * Synthetic Prefetch files for tests and screenshots (no real evidence).
 * buildScca lays out an SCCA body for a given version; mamCompress wraps it
 * in a MAM header using a literal-only Xpress Huffman stream (every symbol
 * 9 bits), which is valid input for the decompressor.
 */

export interface FakePf {
  version: 17 | 23 | 26 | 30 | 31;
  /** For version 30: 'v1' = 0xDC file information (metrics at 0x130), 'v2' = 0xD4. */
  variant?: 'v1' | 'v2';
  exe: string;
  hash: number;
  runCount: number;
  runTimes: bigint[];
  files: string[];
  volume: { path: string; serial: number; created: bigint; dirs: string[]; refs: [number, number][] };
}

const enc16 = (s: string) => { const b = new Uint8Array(s.length * 2); for (let i = 0; i < s.length; i++) { b[2 * i] = s.charCodeAt(i) & 255; b[2 * i + 1] = s.charCodeAt(i) >> 8; } return b; };

export function buildScca(f: FakePf): Uint8Array {
  const v = f.version;
  const fiSize = v === 17 ? 68 : v === 23 ? 156 : v === 26 ? 224 : f.variant === 'v1' ? 224 : 212;
  const mSize = v === 17 ? 20 : 32;
  const vSize = v === 17 ? 40 : v === 23 || v === 26 ? 104 : 96;
  const metricsOff = 84 + fiSize;
  const traceOff = metricsOff + f.files.length * mSize;
  const stringsOff = traceOff; // no trace chains
  const strParts = f.files.map((s) => enc16(s + '\0'));
  const stringsSize = strParts.reduce((s, p) => s + p.length, 0);
  const volOff = (stringsOff + stringsSize + 7) & ~7;
  // volume info block: entry, device path, file refs, dirs
  const devPath = enc16(f.volume.path + '\0');
  const refsHead = v === 17 ? 8 : 16;
  const refsSize = refsHead + f.volume.refs.length * 8;
  const dirParts = f.volume.dirs.map((d) => { const b = new Uint8Array(2 + d.length * 2 + 2); b[0] = d.length & 255; b[1] = d.length >> 8; b.set(enc16(d), 2); return b; });
  const dpo = vSize;
  const fro = dpo + devPath.length;
  const dso = fro + refsSize;
  const volSize = dso + dirParts.reduce((s, p) => s + p.length, 0);
  const total = volOff + volSize;
  const b = new Uint8Array(total);
  const dv = new DataView(b.buffer);
  dv.setUint32(0, v, true);
  b.set([0x53, 0x43, 0x43, 0x41], 4);
  dv.setUint32(8, v === 17 ? 0x0f : 0x11, true);
  dv.setUint32(12, total, true);
  b.set(enc16(f.exe.slice(0, 29)), 16);
  dv.setUint32(76, f.hash, true);
  const fi = 84;
  [metricsOff, f.files.length, traceOff, 0, stringsOff, stringsSize, volOff, 1, volSize].forEach((x, i) => dv.setUint32(fi + 4 * i, x, true));
  const timesAt = v === 17 ? 0x78 : 0x80;
  const slots = v === 17 || v === 23 ? 1 : 8;
  for (let i = 0; i < slots; i++) dv.setBigUint64(timesAt + 8 * i, f.runTimes[i] ?? 0n, true);
  const rc = v === 17 ? 0x90 : v === 23 ? 0x98 : v === 26 || f.variant === 'v1' ? 0xd0 : 0xc8;
  dv.setUint32(rc, f.runCount, true);
  let so = 0;
  f.files.forEach((name, i) => {
    const e = metricsOff + i * mSize;
    if (v === 17) { dv.setUint32(e + 8, so, true); dv.setUint32(e + 12, name.length, true); dv.setUint32(e + 16, 0x200, true); }
    else { dv.setUint32(e + 12, so, true); dv.setUint32(e + 16, name.length, true); dv.setUint32(e + 20, 0x202, true); dv.setUint32(e + 24, 1000 + i, true); dv.setUint16(e + 30, 3, true); }
    so += strParts[i].length;
  });
  let p = stringsOff;
  for (const s of strParts) { b.set(s, p); p += s.length; }
  const ve = volOff;
  dv.setUint32(ve, dpo, true);
  dv.setUint32(ve + 4, f.volume.path.length, true);
  dv.setBigUint64(ve + 8, f.volume.created, true);
  dv.setUint32(ve + 16, f.volume.serial, true);
  dv.setUint32(ve + 20, fro, true);
  dv.setUint32(ve + 24, refsSize, true);
  dv.setUint32(ve + 28, dso, true);
  dv.setUint32(ve + 32, f.volume.dirs.length, true);
  b.set(devPath, volOff + dpo);
  dv.setUint32(volOff + fro, v === 17 ? 1 : 3, true);
  dv.setUint32(volOff + fro + 4, f.volume.refs.length, true);
  f.volume.refs.forEach(([entry, seq], i) => { const r = volOff + fro + refsHead + 8 * i; dv.setUint32(r, entry, true); dv.setUint16(r + 6, seq, true); });
  p = volOff + dso;
  for (const d of dirParts) { b.set(d, p); p += d.length; }
  return b;
}

/** Literal-only Xpress Huffman: all 512 symbols get length 9, so a literal's code is its byte value. */
export function mamCompress(data: Uint8Array): Uint8Array {
  const out: number[] = [];
  for (let start = 0; start < data.length; start += 65536) {
    const chunk = data.subarray(start, Math.min(start + 65536, data.length));
    for (let i = 0; i < 256; i++) out.push(0x99); // lengths 9 / 9
    const B = chunk.length * 9;
    const words = 2 + Math.max(0, Math.ceil((B - 16) / 16));
    const bits = new Uint8Array(words * 16);
    let k = 0;
    for (const x of chunk) for (let j = 8; j >= 0; j--) bits[k++] = (x >> j) & 1;
    for (let w = 0; w < words; w++) {
      let v = 0;
      for (let j = 0; j < 16; j++) v = (v << 1) | bits[w * 16 + j];
      out.push(v & 255, v >> 8);
    }
  }
  const hdr = [0x4d, 0x41, 0x4d, 0x04, data.length & 255, (data.length >> 8) & 255, (data.length >> 16) & 255, (data.length >>> 24) & 255];
  return Uint8Array.from([...hdr, ...out]);
}

/** One 1 KB $MFT FILE record with $STANDARD_INFORMATION and one $FILE_NAME (synthetic). */
export function fileRecord(o: { seq: number; inUse: boolean; dir: boolean; parent: number; name: string; si: bigint[]; fn: bigint[] }): Uint8Array {
  const b = new Uint8Array(1024);
  const v = new DataView(b.buffer);
  b.set([0x46, 0x49, 0x4c, 0x45], 0);
  v.setUint16(4, 0x30, true); // update sequence array offset
  v.setUint16(6, 3, true); // 1 check value + 2 sectors
  v.setUint16(0x10, o.seq, true);
  v.setUint16(0x12, 1, true);
  v.setUint16(0x14, 0x38, true);
  v.setUint16(0x16, (o.inUse ? 1 : 0) | (o.dir ? 2 : 0), true);
  let p = 0x38;
  // $STANDARD_INFORMATION, 72-byte value
  v.setUint32(p, 0x10, true); v.setUint32(p + 4, 0x18 + 72, true); v.setUint32(p + 16, 72, true); v.setUint16(p + 20, 0x18, true);
  o.si.forEach((t, i) => v.setBigUint64(p + 0x18 + 8 * i, t, true));
  p += 0x18 + 72;
  // $FILE_NAME
  const vlen = 0x42 + o.name.length * 2;
  const alen = (0x18 + vlen + 7) & ~7;
  v.setUint32(p, 0x30, true); v.setUint32(p + 4, alen, true); v.setUint32(p + 16, vlen, true); v.setUint16(p + 20, 0x18, true);
  const fv = p + 0x18;
  v.setUint32(fv, o.parent, true); v.setUint16(fv + 6, 1, true);
  o.fn.forEach((t, i) => v.setBigUint64(fv + 8 + 8 * i, t, true));
  b[fv + 0x40] = o.name.length; b[fv + 0x41] = 1;
  for (let i = 0; i < o.name.length; i++) v.setUint16(fv + 0x42 + 2 * i, o.name.charCodeAt(i), true);
  p += alen;
  v.setUint32(p, 0xffffffff, true);
  v.setUint32(0x18, p + 8, true);
  v.setUint32(0x1c, 1024, true);
  // fixups: check value 1 at the end of each sector, originals (0) kept in the array
  v.setUint16(0x30, 1, true);
  v.setUint16(510, 1, true);
  v.setUint16(1022, 1, true);
  return b;
}
