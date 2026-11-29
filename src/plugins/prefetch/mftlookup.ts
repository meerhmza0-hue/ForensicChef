/**
 * File system (MACB) times of .pf files, looked up in a $MFT from the same
 * computer. A .pf file does not hold its own created / modified / accessed
 * times: NTFS keeps them in the file's $MFT record ($STANDARD_INFORMATION
 * and $FILE_NAME). The $MFT is read in slices and only read.
 */
import type { EvidenceFile } from '../../core/plugin';
import { Sha256, SLICE } from '../../core/hash';
import { parseFileRecord, preferredName } from '../ntfs/record';

export interface Macb {
  created: bigint;
  modified: bigint;
  recordChanged: bigint;
  accessed: bigint;
}

export interface PfMftRecord {
  record: number;
  seq: number;
  inUse: boolean;
  /** Name as stored in $FILE_NAME. */
  name: string;
  /** Path of the parent folder, from the $MFT (e.g. \Windows\Prefetch). */
  parentPath: string;
  si?: Macb;
  fn?: Macb;
  /** Data size stored in the record. */
  size?: number;
}

export interface MftLookup {
  file: EvidenceFile;
  sha256: string;
  records: number;
  /** .pf records found in a folder named Prefetch, by lower-case name; in-use records first. */
  byName: Map<string, PfMftRecord[]>;
  /** Newest $STANDARD_INFORMATION modified time in the whole $MFT, as a hint of when it was exported. */
  newestModified: bigint;
}

interface Dir { name: string; parent: number }

/** Scan a $MFT for .pf files. */
export async function lookupPrefetchInMft(file: EvidenceFile, progress?: (msg: string, f: number) => void | Promise<void>): Promise<MftLookup> {
  const head = await file.readRange(0, 4096);
  const alloc = head.length >= 0x20 ? head[0x1c] | (head[0x1d] << 8) | (head[0x1e] << 16) : 0;
  const size = alloc === 4096 ? 4096 : 1024;
  const n = Math.floor(file.size / size);
  const dirs = new Map<number, Dir>();
  const found: (PfMftRecord & { parent: number })[] = [];
  const hash = new Sha256();
  let newest = 0n;
  let index = 0;
  for (let off = 0; off < file.size; off += SLICE) {
    const chunk = await file.readRange(off, Math.min(SLICE, file.size - off));
    hash.update(chunk);
    for (let o = 0; o + size <= chunk.length && index < n; o += size, index++) {
      const raw = chunk.subarray(o, o + size);
      if (raw[0] !== 0x46 || raw[1] !== 0x49 || raw[2] !== 0x4c || raw[3] !== 0x45) continue; // "FILE"
      const rec = parseFileRecord(raw);
      if (!rec) continue;
      if (rec.si && rec.flags & 1 && rec.si.modified > newest) newest = rec.si.modified;
      const fn = preferredName(rec.fns);
      if (!fn) continue;
      if (rec.flags & 2) {
        if (rec.flags & 1) dirs.set(index, { name: fn.name, parent: fn.parent.entry });
        continue;
      }
      if (!/\.pf$/i.test(fn.name)) continue;
      found.push({
        record: index, seq: rec.seq, inUse: (rec.flags & 1) !== 0, name: fn.name, parentPath: '', parent: fn.parent.entry,
        si: rec.si ? { created: rec.si.created, modified: rec.si.modified, recordChanged: rec.si.recordChanged, accessed: rec.si.accessed } : undefined,
        fn: { created: fn.created, modified: fn.modified, recordChanged: fn.recordChanged, accessed: fn.accessed },
        size: rec.dataSize,
      });
    }
    await progress?.(`Looking up .pf files in $MFT… ${index.toLocaleString('en-US')} of ${n.toLocaleString('en-US')} records`, Math.min(1, (off + SLICE) / file.size));
  }
  const pathOf = (r: number): string => {
    const parts: string[] = [];
    for (let i = 0, cur = r; i < 64 && cur !== 5; i++) {
      const d = dirs.get(cur);
      if (!d) return parts.length ? `?\\${parts.reverse().join('\\')}` : '?';
      parts.push(d.name);
      cur = d.parent;
    }
    return `\\${parts.reverse().join('\\')}`;
  };
  const byName = new Map<string, PfMftRecord[]>();
  for (const f of found) {
    f.parentPath = pathOf(f.parent);
    // Only .pf files kept in a Prefetch folder (C:\Windows\Prefetch).
    if (!/(^|\\)prefetch$/i.test(f.parentPath)) continue;
    const { parent: _p, ...rec } = f;
    const k = f.name.toLowerCase();
    byName.set(k, [...(byName.get(k) ?? []), rec].sort((a, b) => Number(b.inUse) - Number(a.inUse)));
  }
  return { file, sha256: hash.hex(), records: n, byName, newestModified: newest };
}
