/** Timestamp conversions. All output is UTC. */

const EPOCH_DIFF_100NS = 116444736000000000n; // 1601-01-01 to 1970-01-01

/**
 * Format a Windows FILETIME (100 ns ticks since 1601-01-01 UTC) as
 * "YYYY-MM-DD HH:MM:SS.fffffff" UTC. Returns '' for 0 and for values that
 * cannot be a real date.
 */
export function filetimeToString(ft: bigint): string {
  if (ft === 0n) return '';
  if (ft < 0n || ft > 2650467743999999999n) return ''; // after year 9999
  const unix100ns = ft - EPOCH_DIFF_100NS;
  let ms = unix100ns / 10000n;
  let frac = unix100ns % 10000000n;
  if (frac < 0n) {
    frac += 10000000n;
  }
  // floor division for dates before 1970
  if (unix100ns < 0n && unix100ns % 10000n !== 0n) ms -= 1n;
  const d = new Date(Number(ms));
  if (isNaN(d.getTime())) return '';
  const iso = d.toISOString(); // YYYY-MM-DDTHH:MM:SS.sssZ
  return iso.slice(0, 10) + ' ' + iso.slice(11, 19) + '.' + frac.toString().padStart(7, '0');
}

export function filetimeFromBytes(b: Uint8Array, o = 0): bigint {
  if (b.length < o + 8) return 0n;
  return new DataView(b.buffer, b.byteOffset + o, 8).getBigUint64(0, true);
}

/** Unix seconds to "YYYY-MM-DD HH:MM:SS" UTC. */
export function unixToString(sec: number): string {
  if (!sec) return '';
  const d = new Date(sec * 1000);
  if (isNaN(d.getTime())) return '';
  const iso = d.toISOString();
  return iso.slice(0, 10) + ' ' + iso.slice(11, 19);
}
