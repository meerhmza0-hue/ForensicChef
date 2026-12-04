/**
 * $I file reader (Recycle Bin metadata, Windows Vista and later).
 *
 * Layout, all little-endian:
 *   0x00  u64  header (format version): 1 = Vista to 8.1, 2 = Windows 10 and 11
 *   0x08  u64  original size in bytes (for a folder, the size of its contents)
 *   0x10  u64  deletion time, FILETIME (UTC)
 *   version 1: 0x18  520 bytes  original path, UTF-16LE, NUL-terminated (260 characters)
 *   version 2: 0x18  u32  path length in characters, including the closing NUL
 *              0x1C  path, UTF-16LE
 *
 * Only reads the bytes it is given and never changes them. Anything odd is
 * reported in `warnings`, never corrected.
 */

export interface IParsed {
  version: number;
  /** Size of the deleted file or folder, as stored. */
  size: bigint;
  /** Deletion time, raw FILETIME (UTC). */
  deleted: bigint;
  /** Original path as stored (closing NUL removed). */
  path: string;
  /** Version 2 only: the stored path length in characters (with the NUL). */
  pathChars?: number;
  /** Bytes this format version expects the file to have. */
  expectedSize: number;
  warnings: string[];
}

export function parseIFile(b: Uint8Array): IParsed {
  if (b.length === 0) throw new Error('Empty file (0 bytes), nothing to parse');
  if (b.length < 0x18) throw new Error(`Too short for a $I file (${b.length} bytes, needs at least 24)`);
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const header = v.getBigUint64(0, true);
  const size = v.getBigUint64(8, true);
  const deleted = v.getBigUint64(0x10, true);
  const warnings: string[] = [];
  if (header === 1n) {
    const end = Math.min(b.length, 0x18 + 520);
    const path = utf16z(b, 0x18, end);
    if (b.length !== 544) warnings.push(`Version 1 files are 544 bytes; this one is ${b.length} bytes.`);
    return { version: 1, size, deleted, path, expectedSize: 544, warnings };
  }
  if (header === 2n) {
    if (b.length < 0x1c) throw new Error(`Version 2 header but only ${b.length} bytes (needs at least 28)`);
    const chars = v.getUint32(0x18, true);
    const want = 0x1c + chars * 2;
    let end = want;
    if (want > b.length) {
      warnings.push(`Stored path length is ${chars} characters (${want} bytes in all) but the file has only ${b.length} bytes; the path is read up to the end of the file.`);
      end = b.length;
    } else if (want < b.length) {
      warnings.push(`File has ${b.length - want} bytes after the path.`);
    }
    const path = utf16z(b, 0x1c, end);
    if (chars > 0 && want <= b.length && (b[want - 2] !== 0 || b[want - 1] !== 0)) warnings.push('The last stored path character is not a closing NUL.');
    return { version: 2, size, deleted, path, pathChars: chars, expectedSize: want, warnings };
  }
  throw new Error(`Unknown $I header value ${header} (expected 1 or 2)`);
}

/** UTF-16LE text from `start` up to the first NUL character or `end`. */
function utf16z(b: Uint8Array, start: number, end: number): string {
  let s = '';
  for (let o = start; o + 1 < end; o += 2) {
    const c = b[o] | (b[o + 1] << 8);
    if (c === 0) break;
    s += String.fromCharCode(c);
  }
  return s;
}

/** "$IABC123.docx" -> "ABC123.docx". Undefined when the name is not a $I/$R name. */
export function rbSuffix(name: string): { kind: 'I' | 'R'; suffix: string } | undefined {
  // Windows names items "$I" or "$R", six random characters, then the original extension.
  if (/^\$I30$/i.test(name) || /^\$Recycle\.Bin$/i.test(name)) return undefined; // NTFS index / the bin folder itself
  const m = /^\$([IR])([^.]{6}(?:\..*)?)$/i.exec(name);
  if (!m) return undefined;
  return { kind: m[1].toUpperCase() as 'I' | 'R', suffix: m[2] };
}

/** The last part of a Windows path ("C:\a\b.txt" -> "b.txt"). */
export function baseName(path: string): string {
  const i = path.lastIndexOf('\\');
  return i >= 0 ? path.slice(i + 1) : path;
}
