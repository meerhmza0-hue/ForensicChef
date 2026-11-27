/**
 * AppCompatCache (ShimCache) decoder for the formats used by
 * Windows Vista/2008, 7/2008 R2, 8, 8.1, 10 and 11.
 *
 * Entries are returned in the order they are stored, which is
 * most-recently-updated first.
 */
import { utf16 } from '../../../core/bytes';
import { filetimeFromBytes, filetimeToString } from '../../../core/time';
import { u16, u32 } from './util';

export interface ShimEntry {
  position: number;
  path: string;
  lastModified: string;
  /** "Yes"/"No" where the format records the insert flag, '' otherwise. */
  executed: string;
  dataSize: number;
}

export interface ShimResult {
  format: string;
  entries: ShimEntry[];
  warnings: string[];
}

function str16(d: Uint8Array, o: number, len: number): string {
  if (o < 0 || o + len > d.length) return '';
  // The NT "\??\" prefix is dropped, as AppCompatCacheParser does.
  return utf16(d.subarray(o, o + len)).replace(/\u0000+$/, '').replace(/^\\\?\?\\/, '');
}

function ft(d: Uint8Array, o: number): string {
  return filetimeToString(filetimeFromBytes(d, o));
}

/** Windows 8.0 ("00ts"), 8.1 ("10ts" with package) and 10/11 ("10ts"). */
function parseTs(d: Uint8Array, start: number, win8: boolean): ShimResult {
  const entries: ShimEntry[] = [];
  const warnings: string[] = [];
  let o = start;
  let format = '';
  while (o + 12 <= d.length) {
    const sig = String.fromCharCode(d[o], d[o + 1], d[o + 2], d[o + 3]);
    if (sig !== '10ts' && sig !== '00ts') {
      warnings.push(`Stopped at offset ${o}: no entry signature.`);
      break;
    }
    const entrySize = u32(d, o + 8);
    const end = o + 12 + entrySize;
    if (end > d.length) {
      warnings.push(`Entry at offset ${o} runs past the end of the data.`);
      break;
    }
    let p = o + 12;
    const pathLen = u16(d, p);
    p += 2;
    const path = str16(d, p, pathLen);
    p += pathLen;
    let executed = '';
    if (win8) {
      format = sig === '00ts' ? 'Windows 8.0' : 'Windows 8.1';
      const pkgLen = u16(d, p);
      p += 2 + pkgLen;
      const insertFlags = u32(d, p);
      p += 8; // insert flags + shim flags
      executed = insertFlags & 0x2 ? 'Yes' : 'No';
    } else {
      format = 'Windows 10/11';
    }
    const lastModified = ft(d, p);
    p += 8;
    const dataSize = u32(d, p);
    entries.push({ position: entries.length, path, lastModified, executed, dataSize });
    o = end;
  }
  return { format, entries, warnings };
}

/** Windows 7 / 2008 R2 (0xBADC0FEE) and Vista / 2008 (0xBADC0FFE), 32 or 64-bit. */
function parseOld(d: Uint8Array, vista: boolean): ShimResult {
  const count = u32(d, 4);
  const header = vista ? 8 : 128;
  const warnings: string[] = [];
  // Decide 32 vs 64-bit from where the first path's offset points.
  const size64 = vista ? 32 : 48;
  const size32 = vista ? 24 : 32;
  const firstOff64 = Number(filetimeFromBytes(d, header + 8));
  const is64 = count > 0 && firstOff64 > 0 && firstOff64 < d.length && firstOff64 >= header + count * size64;
  const size = is64 ? size64 : size32;
  const entries: ShimEntry[] = [];
  for (let i = 0; i < count; i++) {
    const o = header + i * size;
    if (o + size > d.length) {
      warnings.push(`Entry ${i} is past the end of the data.`);
      break;
    }
    const len = u16(d, o);
    const pathOff = is64 ? Number(filetimeFromBytes(d, o + 8)) : u32(d, o + 4);
    const t = is64 ? o + 16 : o + 8;
    const insertFlags = u32(d, t + 8);
    const dataSize = vista ? 0 : is64 ? Number(filetimeFromBytes(d, t + 16)) : u32(d, t + 16);
    entries.push({
      position: i,
      path: str16(d, pathOff, len),
      lastModified: ft(d, t),
      executed: insertFlags & 0x2 ? 'Yes' : 'No',
      dataSize,
    });
  }
  const name = vista ? 'Windows Vista / Server 2008' : 'Windows 7 / Server 2008 R2';
  return { format: `${name} (${is64 ? '64' : '32'}-bit)`, entries, warnings };
}

export function parseShimCache(d: Uint8Array): ShimResult {
  if (d.length < 8) return { format: 'unknown', entries: [], warnings: ['Data is too short.'] };
  const sig = u32(d, 0);
  if (sig === 0xbadc0fee) return parseOld(d, false);
  if (sig === 0xbadc0ffe) return parseOld(d, true);
  if (sig === 0xdeadbeef) return { format: 'Windows XP', entries: [], warnings: ['Windows XP format is not decoded yet.'] };
  if (sig === 0x80 && d.length > 0x84) {
    const s = String.fromCharCode(d[0x80], d[0x81], d[0x82], d[0x83]);
    if (s === '00ts' || s === '10ts') return parseTs(d, 0x80, true);
  }
  // Windows 10/11: the first DWORD is the header size (0x30 or 0x34).
  if ((sig === 0x30 || sig === 0x34) && d.length > sig + 4) return parseTs(d, sig, false);
  return { format: 'unknown', entries: [], warnings: [`Unknown header 0x${sig.toString(16)}.`] };
}
