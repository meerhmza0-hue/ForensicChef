/**
 * Recover deleted keys and values from unallocated (free) cells.
 * Free cells keep their old contents until reused, and adjacent free cells
 * are merged, so each free region is scanned for old cell headers.
 */
import { BASE_BLOCK_SIZE, Hive, RegKey, RegValue } from './hive';

export interface DeletedScan {
  keys: RegKey[];
  /** Deleted values not referenced by any recovered key. */
  orphanValues: RegValue[];
}

function plausibleNk(h: Hive, p: number, regionEnd: number): boolean {
  const r = h.r;
  const size = Math.abs(r.i32(p));
  if (size < 0x50 || size % 8 !== 0 || p + size > regionEnd) return false;
  const d = p + 4;
  const nameLen = r.u16(d + 0x48);
  if (nameLen === 0 || nameLen > 512 || 0x4c + nameLen > size - 4) return false;
  const flags = r.u16(d + 2);
  if (flags & 0xfc00) return false;
  const ft = r.u64(d + 4);
  // Between 1990 and 2100 as FILETIME.
  return ft > 0x0172e4fb2e2b0000n && ft < 0x0274bb2b63c58000n;
}

function plausibleVk(h: Hive, p: number, regionEnd: number): boolean {
  const r = h.r;
  const size = Math.abs(r.i32(p));
  if (size < 0x18 || size % 8 !== 0 || p + size > regionEnd) return false;
  const d = p + 4;
  const nameLen = r.u16(d + 2);
  if (0x14 + nameLen > size - 4) return false;
  const flags = r.u16(d + 0x10);
  return (flags & 0xfffe) === 0;
}

export function scanDeleted(h: Hive): DeletedScan {
  const keys: RegKey[] = [];
  const values: RegValue[] = [];
  for (const c of h.cells()) {
    if (c.allocated) continue;
    const end = c.abs + c.size;
    // Old cells start on 8-byte boundaries inside the free region.
    for (let p = c.abs; p + 8 <= end; p += 8) {
      const sig = h.r.ascii(p + 4, 2);
      if (sig === 'nk' && plausibleNk(h, p, end)) {
        const k = h.keyAt(p - BASE_BLOCK_SIZE, true);
        if (k) keys.push(k);
      } else if (sig === 'vk' && plausibleVk(h, p, end)) {
        const v = h.valueAt(p - BASE_BLOCK_SIZE, true);
        if (v) values.push(v);
      }
    }
  }
  const claimed = new Set<number>();
  for (const k of keys) for (const v of k.values()) claimed.add(v.offset);
  return { keys, orphanValues: values.filter((v) => !claimed.has(v.offset)) };
}
