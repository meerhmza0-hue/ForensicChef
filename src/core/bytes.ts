/**
 * Read-only little-endian helpers over a Uint8Array.
 * Nothing in this module writes to the buffer it is given.
 */

export class ByteReader {
  readonly bytes: Uint8Array;
  private readonly view: DataView;

  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }

  get length(): number {
    return this.bytes.length;
  }

  inBounds(offset: number, size: number): boolean {
    return offset >= 0 && size >= 0 && offset + size <= this.bytes.length;
  }

  u8(o: number): number {
    return this.view.getUint8(o);
  }
  u16(o: number): number {
    return this.view.getUint16(o, true);
  }
  u32(o: number): number {
    return this.view.getUint32(o, true);
  }
  i32(o: number): number {
    return this.view.getInt32(o, true);
  }
  u64(o: number): bigint {
    return this.view.getBigUint64(o, true);
  }
  u32be(o: number): number {
    return this.view.getUint32(o, false);
  }

  /** A view (not a copy) of a slice. Callers must treat it as read-only. */
  slice(o: number, size: number): Uint8Array {
    const start = Math.max(0, Math.min(o, this.bytes.length));
    const end = Math.max(start, Math.min(o + size, this.bytes.length));
    return this.bytes.subarray(start, end);
  }

  ascii(o: number, size: number): string {
    return latin1(this.slice(o, size));
  }
}

export function latin1(b: Uint8Array): string {
  let s = '';
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return s;
}

const utf16Decoder = new TextDecoder('utf-16le', { fatal: false });

/** Decode UTF-16LE; an odd trailing byte is ignored. */
export function utf16(b: Uint8Array): string {
  const even = b.length & ~1;
  return utf16Decoder.decode(b.subarray(0, even));
}

/** Decode UTF-16LE up to the first NUL character. */
export function utf16z(b: Uint8Array): string {
  const s = utf16(b);
  const nul = s.indexOf('\u0000');
  return nul >= 0 ? s.slice(0, nul) : s;
}

export function hex(b: Uint8Array, max = Infinity): string {
  const n = Math.min(b.length, max);
  let s = '';
  for (let i = 0; i < n; i++) {
    if (i) s += ' ';
    s += b[i].toString(16).padStart(2, '0').toUpperCase();
  }
  if (b.length > n) s += ' …';
  return s;
}

export function hex32(n: number): string {
  return '0x' + (n >>> 0).toString(16).toUpperCase().padStart(8, '0');
}

export function guidAt(b: Uint8Array, o = 0): string {
  if (b.length < o + 16) return '';
  const v = new DataView(b.buffer, b.byteOffset + o, 16);
  const h = (n: number, w: number) => n.toString(16).padStart(w, '0');
  const d1 = h(v.getUint32(0, true), 8);
  const d2 = h(v.getUint16(4, true), 4);
  const d3 = h(v.getUint16(6, true), 4);
  let d4 = '';
  for (let i = 8; i < 10; i++) d4 += h(v.getUint8(i), 2);
  let d5 = '';
  for (let i = 10; i < 16; i++) d5 += h(v.getUint8(i), 2);
  return `{${d1}-${d2}-${d3}-${d4}-${d5}}`.toUpperCase();
}
