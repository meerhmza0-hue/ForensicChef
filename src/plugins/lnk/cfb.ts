/**
 * Read-only reader for OLE compound files (MS-CFB), the container used by
 * AutomaticDestinations jump lists. Written from the MS-CFB specification.
 *
 * Nothing here writes to the input. Problems (a sector chain that loops or
 * points past the end, a stream shorter than its stated size) are reported
 * as warnings and the stream is returned as far as it could be read; nothing
 * is "repaired".
 */
import { ByteReader, utf16 } from '../../core/bytes';

export const CFB_SIGNATURE = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];

const FREESECT = 0xffffffff;
const MAXREGSECT = 0xfffffffa;
const NOSTREAM = 0xffffffff;

export interface CfbEntry {
  /** Index in the directory. */
  sid: number;
  name: string;
  /** 0 unused, 1 storage, 2 stream, 5 root. */
  type: number;
  left: number;
  right: number;
  child: number;
  start: number;
  size: number;
}

export interface CfbFile {
  majorVersion: number;
  sectorSize: number;
  miniSectorSize: number;
  entries: CfbEntry[];
  /** Streams directly under the root storage, by name. */
  streams: Map<string, CfbEntry>;
  warnings: string[];
  /** Read a stream's bytes. A copy assembled from the sectors; the input is never changed. */
  read(e: CfbEntry): Uint8Array;
}

export function isCfb(b: Uint8Array): boolean {
  return b.length >= 8 && CFB_SIGNATURE.every((x, i) => b[i] === x);
}

export function parseCfb(bytes: Uint8Array): CfbFile {
  if (bytes.length === 0) throw new Error('Empty file (0 bytes)');
  if (!isCfb(bytes)) throw new Error('Not an OLE compound file (signature D0 CF 11 E0 A1 B1 1A E1 missing)');
  if (bytes.length < 512) throw new Error(`Too short for a compound file header (${bytes.length} bytes)`);
  const r = new ByteReader(bytes);
  const warnings: string[] = [];
  const majorVersion = r.u16(0x1a);
  const sectorShift = r.u16(0x1e);
  const miniShift = r.u16(0x20);
  if (sectorShift !== 9 && sectorShift !== 12) throw new Error(`Unsupported sector size 2^${sectorShift}`);
  const sectorSize = 1 << sectorShift;
  const miniSectorSize = 1 << miniShift;
  const nFat = r.u32(0x2c);
  const dirStart = r.u32(0x30);
  const cutoff = r.u32(0x38);
  const miniFatStart = r.u32(0x3c);
  const nMiniFat = r.u32(0x40);
  let difatSector = r.u32(0x44);
  const nDifat = r.u32(0x48);

  const sectorCount = Math.floor((bytes.length - sectorSize) / sectorSize) + ((bytes.length - sectorSize) % sectorSize ? 1 : 0);
  const sectorBytes = (n: number): Uint8Array => r.slice((n + 1) * sectorSize, sectorSize);

  // FAT sector list from the header DIFAT plus any DIFAT sectors.
  const fatSectors: number[] = [];
  for (let i = 0; i < 109; i++) {
    const s = r.u32(0x4c + i * 4);
    if (s <= MAXREGSECT) fatSectors.push(s);
  }
  const seenDifat = new Set<number>();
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

  const fat: number[] = [];
  for (const s of fatSectors) {
    const sb = new ByteReader(sectorBytes(s));
    for (let i = 0; i + 4 <= sb.length; i += 4) fat.push(sb.u32(i));
  }

  const chain = (start: number, table: number[], limit: number, what: string): number[] => {
    const out: number[] = [];
    const seen = new Set<number>();
    let s = start;
    while (s <= MAXREGSECT) {
      if (seen.has(s)) { warnings.push(`${what}: sector chain loops at ${s}`); break; }
      if (s >= limit || s >= table.length) { warnings.push(`${what}: sector ${s} is out of range`); break; }
      seen.add(s);
      out.push(s);
      s = table[s];
    }
    if (s === FREESECT) warnings.push(`${what}: sector chain ends on a free sector`);
    return out;
  };
  const readBig = (start: number, what: string): Uint8Array => {
    const secs = chain(start, fat, sectorCount, what);
    const out = new Uint8Array(secs.length * sectorSize);
    secs.forEach((s, i) => out.set(sectorBytes(s), i * sectorSize));
    return out;
  };

  // Directory.
  const dir = readBig(dirStart, 'Directory');
  const dr = new ByteReader(dir);
  const entries: CfbEntry[] = [];
  for (let o = 0, sid = 0; o + 128 <= dir.length; o += 128, sid++) {
    const nameLen = dr.u16(o + 64);
    const type = dr.u8(o + 66);
    const name = nameLen >= 2 && nameLen <= 64 ? utf16(dr.slice(o, nameLen - 2)) : '';
    const sizeLo = dr.u32(o + 120);
    const sizeHi = dr.u32(o + 124);
    entries.push({
      sid, name, type,
      left: dr.u32(o + 68), right: dr.u32(o + 72), child: dr.u32(o + 76),
      start: dr.u32(o + 116),
      // Version 3 files: the high 32 bits may hold junk and must be ignored (MS-CFB 2.6.3).
      size: majorVersion === 3 ? sizeLo : sizeHi * 2 ** 32 + sizeLo,
    });
  }
  const root = entries[0];
  if (!root || root.type !== 5) throw new Error('Compound file has no root entry');

  // Mini stream and mini FAT.
  const miniStream = root.start <= MAXREGSECT ? readBig(root.start, 'Mini stream') : new Uint8Array(0);
  const miniFat: number[] = [];
  if (nMiniFat && miniFatStart <= MAXREGSECT) {
    const mf = new ByteReader(readBig(miniFatStart, 'Mini FAT'));
    for (let i = 0; i + 4 <= mf.length; i += 4) miniFat.push(mf.u32(i));
  }

  // Streams directly under the root: walk the red-black tree of the root's children.
  const streams = new Map<string, CfbEntry>();
  const seen = new Set<number>();
  const walk = (sid: number) => {
    const stack = [sid];
    while (stack.length) {
      const s = stack.pop()!;
      if (s === NOSTREAM || s >= entries.length || seen.has(s)) continue;
      seen.add(s);
      const e = entries[s];
      if (e.type === 2) streams.set(e.name, e);
      stack.push(e.left, e.right);
    }
  };
  walk(root.child);

  const read = (e: CfbEntry): Uint8Array => {
    if (e.size === 0) return new Uint8Array(0);
    let data: Uint8Array;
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
