const MAX_BYTES = 64 * 1024;

/** Classic offset / hex / ASCII dump. */
export function hexDump(b: Uint8Array): string {
  const n = Math.min(b.length, MAX_BYTES);
  if (!b.length) return '(no data)';
  const lines: string[] = [];
  for (let o = 0; o < n; o += 16) {
    let hx = '';
    let asc = '';
    for (let i = 0; i < 16; i++) {
      if (o + i < n) {
        const x = b[o + i];
        hx += x.toString(16).padStart(2, '0').toUpperCase() + (i === 7 ? '  ' : ' ');
        asc += x >= 0x20 && x < 0x7f ? String.fromCharCode(x) : '.';
      } else {
        hx += i === 7 ? '    ' : '   ';
      }
    }
    lines.push(`${o.toString(16).padStart(8, '0').toUpperCase()}  ${hx} ${asc}`);
  }
  if (b.length > n) lines.push(`… ${b.length - n} more bytes not shown`);
  return lines.join('\n');
}
