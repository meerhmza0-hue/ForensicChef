const decoder = new TextDecoder('utf-8', { fatal: false });

/** Iterate lines of a UTF-8 buffer without building one giant string. */
export function* lines(data: Uint8Array): Generator<string> {
  const CHUNK = 1 << 20;
  let carry = '';
  for (let off = 0; off < data.length; off += CHUNK) {
    const end = Math.min(off + CHUNK, data.length);
    const text = carry + decoder.decode(data.subarray(off, end), { stream: end < data.length });
    const parts = text.split('\n');
    carry = parts.pop() ?? '';
    for (const p of parts) yield p.endsWith('\r') ? p.slice(0, -1) : p;
  }
  if (carry) yield carry;
}

/** Ratio of printable bytes in a sample — cheap "is this text?" test. */
export function textRatio(b: Uint8Array): number {
  if (!b.length) return 0;
  let ok = 0;
  const n = Math.min(b.length, 8192);
  for (let i = 0; i < n; i++) {
    const c = b[i];
    if (c === 9 || c === 10 || c === 13 || (c >= 32 && c !== 127)) ok++;
  }
  return ok / n;
}

export function headText(b: Uint8Array, n = 16384): string[] {
  return decoder.decode(b.subarray(0, n)).split(/\r?\n/).slice(0, -1).filter((l) => l.trim());
}
