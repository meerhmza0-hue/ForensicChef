/**
 * Marvin32 hash, used by Windows to protect new-format transaction log
 * entries. Returns the 64-bit result as a bigint.
 */

export const LOG_SEED = 0x82ef4d887a4e55c5n;

function rotl(x: number, n: number): number {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

export function marvin32(data: Uint8Array, seed: bigint = LOG_SEED): bigint {
  let lo = Number(seed & 0xffffffffn) >>> 0;
  let hi = Number((seed >> 32n) & 0xffffffffn) >>> 0;

  const mix = () => {
    hi = (hi ^ lo) >>> 0;
    lo = rotl(lo, 20);
    lo = (lo + hi) >>> 0;
    hi = rotl(hi, 9);
    hi = (hi ^ lo) >>> 0;
    lo = rotl(lo, 27);
    lo = (lo + hi) >>> 0;
    hi = rotl(hi, 19);
  };

  const v = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const len = data.length;
  let i = 0;
  for (; i + 4 <= len; i += 4) {
    lo = (lo + v.getUint32(i, true)) >>> 0;
    mix();
  }
  let final = 0x80;
  const rem = len - i;
  if (rem === 1) final = 0x8000 | data[i];
  else if (rem === 2) final = 0x800000 | data[i] | (data[i + 1] << 8);
  else if (rem === 3) final = (0x80000000 | data[i] | (data[i + 1] << 8) | (data[i + 2] << 16)) >>> 0;
  lo = (lo + final) >>> 0;
  mix();
  mix();
  return (BigInt(hi) << 32n) | BigInt(lo);
}
