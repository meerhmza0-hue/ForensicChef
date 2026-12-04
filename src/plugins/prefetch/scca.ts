/**
 * Prefetch (.pf) file parser. Handles the "MAM" compressed container
 * (Windows 8 and later) and the SCCA body for format versions 17 (XP/2003),
 * 23 (Vista/7), 26 (8/8.1), 30 (10/11) and 31 (11 24H2).
 *
 * Only reads. Every number and string comes from the file; nothing is
 * converted. Times are FILETIMEs (stored as UTC) kept as raw ticks.
 */
import { crc32, xpressHuffmanDecompress } from './xpress';

export interface PfMetric {
  index: number;
  fileName: string;
  /** For 23+: trace chain start index and count; for 17: start time / duration. */
  a: number;
  b: number;
  /** Average duration (23+ only). */
  avg?: number;
  flags: number;
  /** NTFS file reference of the loaded file (23+), 0 when not stored. */
  mftEntry?: number;
  mftSeq?: number;
}

export interface PfVolume {
  index: number;
  devicePath: string;
  created: bigint;
  serial: number;
  dirs: string[];
  fileRefs: { entry: number; seq: number }[];
  /** Version field of the file references block. */
  fileRefsVersion?: number;
}

export interface PfCompression {
  signature: string;
  decompressedSize: number;
  compressedSize: number;
  crcStored?: number;
  crcCalc?: number;
}

export interface PfParsed {
  compression?: PfCompression;
  /** The SCCA bytes (decompressed copy when compressed). */
  body: Uint8Array;
  version: number;
  signature: string;
  sizeField: number;
  exeName: string;
  hash: number;
  headerFlags: number;
  /** File information layout name, e.g. "v30 variant 2". */
  layout: string;
  metricsOffset: number;
  metricsCount: number;
  traceOffset: number;
  traceCount: number;
  stringsOffset: number;
  stringsSize: number;
  volumesOffset: number;
  volumesCount: number;
  volumesSize: number;
  runCount: number;
  /** All stored last run slots (1 for v17/23, 8 for 26+), including empty ones (0n). */
  runTimes: bigint[];
  metrics: PfMetric[];
  /** File name strings in the order stored (the "files loaded" list). */
  filenames: string[];
  volumes: PfVolume[];
  warnings: string[];
}

export class PfError extends Error {}

const u16 = (b: Uint8Array, o: number) => (o + 2 <= b.length ? b[o] | (b[o + 1] << 8) : 0);
const u32 = (b: Uint8Array, o: number) => (o + 4 <= b.length ? (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0 : 0);
const u64 = (b: Uint8Array, o: number) => (o + 8 <= b.length ? BigInt(u32(b, o)) | (BigInt(u32(b, o + 4)) << 32n) : 0n);

function utf16At(b: Uint8Array, o: number, chars: number): string {
  let s = '';
  for (let i = 0; i < chars && o + 2 * i + 1 < b.length; i++) s += String.fromCharCode(u16(b, o + 2 * i));
  return s;
}

function utf16zAt(b: Uint8Array, o: number, maxBytes: number): string {
  let s = '';
  for (let i = 0; i + 1 < maxBytes && o + i + 1 < b.length; i += 2) {
    const c = u16(b, o + i);
    if (!c) break;
    s += String.fromCharCode(c);
  }
  return s;
}

/**
 * True when the first bytes are a Prefetch file: "SCCA" at offset 4, or a
 * MAM header whose data starts with an SCCA header once decompressed (other
 * Windows files, like ResPriUHMStaticDb.ebd, use MAM too). Give at least the
 * first 4 KB of the file.
 */
export function looksLikePrefetch(b: Uint8Array): boolean {
  if (b.length < 8) return false;
  const scca = (x: Uint8Array) => x[4] === 0x53 && x[5] === 0x43 && x[6] === 0x43 && x[7] === 0x41;
  if (b[0] === 0x4d && b[1] === 0x41 && b[2] === 0x4d && (b[3] & 0x7f) === 4) {
    try {
      return scca(xpressHuffmanDecompress(b.subarray(b[3] & 0x80 ? 12 : 8), 8));
    } catch {
      return false;
    }
  }
  return scca(b);
}

/** Decompress (when needed) and parse one Prefetch file. `file` is only read. */
export function parsePrefetch(file: Uint8Array): PfParsed {
  const warnings: string[] = [];
  let body = file;
  let compression: PfCompression | undefined;
  if (file.length >= 8 && file[0] === 0x4d && file[1] === 0x41 && file[2] === 0x4d) {
    const sigByte = file[3];
    const withCrc = (sigByte & 0x80) !== 0;
    if ((sigByte & 0x7f) !== 4) throw new PfError(`MAM header with compression type ${sigByte & 0x7f} (only 4, Xpress Huffman, is used by Windows for Prefetch)`);
    const dsize = u32(file, 4);
    const dataStart = withCrc ? 12 : 8;
    compression = { signature: `MAM\\x${sigByte.toString(16).padStart(2, '0')}`, decompressedSize: dsize, compressedSize: file.length - dataStart };
    if (withCrc) {
      compression.crcStored = u32(file, 8);
      const head = file.slice(0, 12);
      head[8] = head[9] = head[10] = head[11] = 0;
      compression.crcCalc = crc32([head, file.subarray(12)]);
      if (compression.crcCalc !== compression.crcStored) warnings.push('MAM CRC32 does not match the stored value');
    }
    if (dsize > 64 * 1024 * 1024) throw new PfError(`Decompressed size ${dsize} bytes is too large for a Prefetch file`);
    body = xpressHuffmanDecompress(file.subarray(dataStart), dsize);
  }
  if (body.length < 84) throw new PfError('File is too small for a Prefetch header');
  const signature = String.fromCharCode(body[4], body[5], body[6], body[7]);
  if (signature !== 'SCCA') throw new PfError(`Signature is "${signature}", expected SCCA`);
  const version = u32(body, 0);
  const sizeField = u32(body, 12);
  if (sizeField !== body.length) warnings.push(`Size in header (${sizeField}) differs from the ${compression ? 'decompressed' : 'file'} size (${body.length})`);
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

  let layout: string;
  let runCountAt: number;
  let timesAt: number;
  let slots: number;
  switch (version) {
    case 17: layout = 'v17 (Windows XP / 2003)'; timesAt = 0x78; slots = 1; runCountAt = 0x90; break;
    case 23: layout = 'v23 (Windows Vista / 7)'; timesAt = 0x80; slots = 1; runCountAt = 0x98; break;
    case 26: layout = 'v26 (Windows 8 / 8.1)'; timesAt = 0x80; slots = 8; runCountAt = 0xd0; break;
    case 30:
    case 31:
      timesAt = 0x80; slots = 8;
      // Two file information sizes exist; the metrics array follows it directly.
      if (metricsOffset === 0x128) { runCountAt = 0xc8; layout = `v${version} (file information 0xD4 bytes)`; }
      else { runCountAt = 0xd0; layout = `v${version} (file information 0xDC bytes)`; }
      break;
    default:
      throw new PfError(`Prefetch format version ${version} is not known`);
  }
  const runTimes: bigint[] = [];
  for (let i = 0; i < slots; i++) runTimes.push(u64(body, timesAt + 8 * i));
  const runCount = u32(body, runCountAt);

  const inBody = (o: number, n: number, what: string) => {
    if (o + n > body.length) { warnings.push(`${what} runs past the end of the data`); return false; }
    return true;
  };

  // File name strings.
  const filenames: string[] = [];
  if (stringsSize && inBody(stringsOffset, stringsSize, 'File name strings')) {
    let cur = '';
    for (let o = stringsOffset; o + 1 < stringsOffset + stringsSize; o += 2) {
      const c = u16(body, o);
      if (c) cur += String.fromCharCode(c);
      else { if (cur) filenames.push(cur); cur = ''; }
    }
    if (cur) filenames.push(cur);
  }

  // Metrics.
  const metrics: PfMetric[] = [];
  const mSize = version === 17 ? 20 : 32;
  if (metricsCount && inBody(metricsOffset, metricsCount * mSize, 'Metrics array')) {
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
          index: i, a: u32(body, e), b: u32(body, e + 4), avg: u32(body, e + 8),
          fileName: utf16At(body, stringsOffset + so, sc), flags: u32(body, e + 20),
          mftEntry: u32(body, e + 24) + u16(body, e + 28) * 0x100000000, mftSeq: u16(body, e + 30),
        });
      }
    }
  }

  // Volumes.
  const volumes: PfVolume[] = [];
  const vSize = version === 17 ? 40 : version === 23 || version === 26 ? 104 : 96;
  if (volumesCount && inBody(volumesOffset, volumesCount * vSize, 'Volume information')) {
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
      const dirs: string[] = [];
      let p = volumesOffset + dso;
      for (let d = 0; d < dsc; d++) {
        if (p + 2 > body.length) { warnings.push(`Volume ${i}: directory strings run past the end`); break; }
        const n = u16(body, p);
        dirs.push(utf16At(body, p + 2, n));
        p += 2 + 2 * n + 2;
      }
      const fileRefs: { entry: number; seq: number }[] = [];
      let fileRefsVersion: number | undefined;
      if (frs >= 8 && inBody(volumesOffset + fro, frs, `Volume ${i} file references`)) {
        const fb = volumesOffset + fro;
        fileRefsVersion = u32(body, fb);
        const n = u32(body, fb + 4);
        // Version 17 has no padding; later versions have 8 bytes before the array.
        const start = fb + (version === 17 ? 8 : 16);
        for (let k = 0; k < n && start + 8 * k + 8 <= fb + frs; k++) {
          const r = start + 8 * k;
          fileRefs.push({ entry: u32(body, r) + u16(body, r + 4) * 0x100000000, seq: u16(body, r + 6) });
        }
      }
      volumes.push({ index: i, devicePath, created, serial, dirs, fileRefs, fileRefsVersion });
    }
  }

  return {
    compression, body, version, signature, sizeField, exeName, hash, headerFlags, layout,
    metricsOffset, metricsCount, traceOffset, traceCount, stringsOffset, stringsSize,
    volumesOffset, volumesCount, volumesSize, runCount, runTimes, metrics, filenames, volumes, warnings,
  };
}

/** Prefetch hash from a file name like "CMD.EXE-0BD30981.pf", or undefined. */
export function hashFromName(name: string): number | undefined {
  const m = /-([0-9A-F]{8})\.pf$/i.exec(name);
  return m ? parseInt(m[1], 16) : undefined;
}

/**
 * The loaded file that is the executable itself: the first file name
 * string ending in \<exe name>, as PECmd does. '' when none matches.
 */
export function exePath(p: PfParsed): string {
  const name = p.exeName.toUpperCase();
  if (!name) return '';
  const hit = p.filenames.find((f) => f.toUpperCase().endsWith('\\' + name));
  if (hit) return hit;
  // The stored name is cut at 29 characters; match its start then.
  if (name.length >= 29) return p.filenames.find((f) => (f.toUpperCase().split('\\').pop() ?? '').startsWith(name)) ?? '';
  return '';
}
