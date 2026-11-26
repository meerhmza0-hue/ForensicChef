/**
 * Read tar and zip archives in memory, so a whole /var/log can be dropped in at once.
 * tar: POSIX ustar, GNU (long names, base-256 sizes) and pax (path / size / mtime overrides).
 * zip: stored and deflate entries, ZIP64 sizes and offsets, Unix mtime extra field.
 * Nothing here touches the network; deflate uses the browser's DecompressionStream.
 */

export interface ArchiveEntry { path: string; data: Uint8Array; mtime: number }
export interface Archive { kind: 'tar' | 'zip'; entries: ArchiveEntry[]; skipped: Record<string, number> }

const utf8 = new TextDecoder();
/** Refuse single entries that would inflate past this (zip bombs, browser memory). */
const MAX_ENTRY = 1 << 30;

/* ------------------------------------------------------------------ tar */

function cstr(b: Uint8Array): string {
  const z = b.indexOf(0);
  return utf8.decode(z < 0 ? b : b.subarray(0, z));
}

function octal(b: Uint8Array): number {
  if (b[0] & 0x80) {
    // GNU base-256: big-endian, top bit of the first byte is the marker.
    let n = b[0] & 0x7f;
    for (let k = 1; k < b.length; k++) n = n * 256 + b[k];
    return n;
  }
  const s = cstr(b).trim();
  return s ? parseInt(s, 8) : 0;
}

function tarChecksumOk(h: Uint8Array): boolean {
  const want = octal(h.subarray(148, 156));
  let sum = 0;
  for (let k = 0; k < 512; k++) sum += k >= 148 && k < 156 ? 0x20 : h[k];
  return sum === want;
}

export function isTar(b: Uint8Array): boolean {
  return b.length >= 512 && b[0] !== 0 && tarChecksumOk(b.subarray(0, 512));
}

/** pax extended header records: "<len> key=value\n". */
function pax(b: Uint8Array): Record<string, string> {
  const out: Record<string, string> = {};
  let p = 0;
  while (p < b.length) {
    const sp = b.indexOf(0x20, p);
    if (sp < 0) break;
    const len = parseInt(utf8.decode(b.subarray(p, sp)), 10);
    if (!(len > 0)) break;
    const rec = utf8.decode(b.subarray(sp + 1, p + len - 1));
    const eq = rec.indexOf('=');
    if (eq > 0) out[rec.slice(0, eq)] = rec.slice(eq + 1);
    p += len;
  }
  return out;
}

export function untar(b: Uint8Array): Archive {
  const entries: ArchiveEntry[] = [];
  const skipped: Record<string, number> = {};
  const skip = (why: string) => { skipped[why] = (skipped[why] ?? 0) + 1; };
  let longName: string | undefined;
  let ext: Record<string, string> = {};
  let p = 0;
  while (p + 512 <= b.length) {
    const h = b.subarray(p, p + 512);
    if (h.every((x) => x === 0)) break; // end-of-archive marker
    if (!tarChecksumOk(h)) { skip('damaged header'); break; }
    const type = String.fromCharCode(h[156] || 0x30);
    let size = octal(h.subarray(124, 136));
    if (ext.size && !'xgLK'.includes(type)) size = +ext.size;
    const start = p + 512;
    const body = b.subarray(start, Math.min(b.length, start + size));
    p = start + Math.ceil(size / 512) * 512;

    if (type === 'x') { ext = pax(body); continue; }
    if (type === 'g') continue;
    if (type === 'L') { longName = cstr(body); continue; }
    if (type === 'K') continue;

    const magic = cstr(h.subarray(257, 263));
    const prefix = magic.startsWith('ustar') ? cstr(h.subarray(345, 500)) : '';
    let path = ext.path ?? longName ?? (prefix ? `${prefix}/${cstr(h.subarray(0, 100))}` : cstr(h.subarray(0, 100)));
    const mtime = (ext.mtime ? parseFloat(ext.mtime) : octal(h.subarray(136, 148))) * 1000;
    longName = undefined;
    ext = {};
    path = path.replace(/^(\.\/)+|^\/+/, '');

    if (type === '5') continue; // directory
    if (type !== '0' && type !== '7') { skip(type === '2' || type === '1' ? 'link' : 'special file'); continue; }
    if (body.length < size) { skip('truncated'); break; }
    entries.push({ path, data: body, mtime });
  }
  return { kind: 'tar', entries, skipped };
}

/* ------------------------------------------------------------------ zip */

export function isZip(b: Uint8Array): boolean {
  return b.length >= 22 && b[0] === 0x50 && b[1] === 0x4b && (b[2] === 3 || b[2] === 5) && (b[3] === 4 || b[3] === 6);
}

async function inflateRaw(data: Uint8Array): Promise<Uint8Array> {
  const stream = new Blob([data as BlobPart]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

/** DOS date/time carries no timezone; it is treated as UTC. */
function dosTime(date: number, time: number): number {
  return Date.UTC(1980 + (date >> 9), ((date >> 5) & 15) - 1, date & 31, time >> 11, (time >> 5) & 63, (time & 31) * 2);
}

export async function unzip(b: Uint8Array): Promise<Archive> {
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const u16 = (o: number) => dv.getUint16(o, true);
  const u32 = (o: number) => dv.getUint32(o, true);
  const u64 = (o: number) => Number(dv.getBigUint64(o, true));

  let eocd = -1;
  for (let o = b.length - 22; o >= Math.max(0, b.length - 22 - 0xffff); o--) {
    if (u32(o) === 0x06054b50) { eocd = o; break; }
  }
  if (eocd < 0) throw new Error('zip: end of central directory not found (truncated archive?)');
  let count = u16(eocd + 10);
  let cd = u32(eocd + 16);
  if ((count === 0xffff || cd === 0xffffffff) && eocd >= 20 && u32(eocd - 20) === 0x07064b50) {
    const z64 = u64(eocd - 12);
    if (u32(z64) !== 0x06064b50) throw new Error('zip: bad ZIP64 end record');
    count = u64(z64 + 32);
    cd = u64(z64 + 48);
  }

  const entries: ArchiveEntry[] = [];
  const skipped: Record<string, number> = {};
  const skip = (why: string) => { skipped[why] = (skipped[why] ?? 0) + 1; };
  let p = cd;
  for (let n = 0; n < count; n++) {
    if (p + 46 > b.length || u32(p) !== 0x02014b50) { skip('damaged directory'); break; }
    const flags = u16(p + 8);
    const method = u16(p + 10);
    let csize = u32(p + 20);
    let usize = u32(p + 24);
    const nameLen = u16(p + 28);
    const extraLen = u16(p + 30);
    const commentLen = u16(p + 32);
    let local = u32(p + 42);
    const path = utf8.decode(b.subarray(p + 46, p + 46 + nameLen)).replace(/\\/g, '/').replace(/^(\.\/)+|^\/+/, '');
    let mtime = dosTime(u16(p + 14), u16(p + 12));
    // Extra fields: ZIP64 sizes/offset and the Unix extended timestamp.
    for (let e = p + 46 + nameLen, end = e + extraLen; e + 4 <= end;) {
      const id = u16(e);
      const len = u16(e + 2);
      let q = e + 4;
      if (id === 0x0001) {
        if (usize === 0xffffffff) { usize = u64(q); q += 8; }
        if (csize === 0xffffffff) { csize = u64(q); q += 8; }
        if (local === 0xffffffff) local = u64(q);
      } else if (id === 0x5455 && len >= 5 && b[q] & 1) {
        mtime = u32(q + 1) * 1000;
      }
      e += 4 + len;
    }
    p += 46 + nameLen + extraLen + commentLen;

    if (path.endsWith('/')) continue; // directory
    if (flags & 1) { skip('encrypted'); continue; }
    if (method !== 0 && method !== 8) { skip(`unsupported compression (method ${method})`); continue; }
    if (usize > MAX_ENTRY) { skip('larger than 1 GB'); continue; }
    if (local + 30 > b.length || u32(local) !== 0x04034b50) { skip('damaged entry'); continue; }
    const start = local + 30 + u16(local + 26) + u16(local + 28);
    const raw = b.subarray(start, start + csize);
    if (raw.length < csize) { skip('truncated'); continue; }
    try {
      const data = method === 0 ? raw : await inflateRaw(raw);
      if (data.length !== usize) { skip('damaged entry'); continue; }
      entries.push({ path, data, mtime });
    } catch {
      skip('damaged entry');
    }
  }
  return { kind: 'zip', entries, skipped };
}

/* ------------------------------------------------------------------ common */

/** Files that are never evidence: empty files and macOS archive litter. */
export function isJunk(path: string, size: number): string | undefined {
  if (size === 0) return 'empty';
  const base = path.slice(path.lastIndexOf('/') + 1);
  if (/(^|\/)__MACOSX\//.test(path) || base.startsWith('._') || base === '.DS_Store') return 'macOS metadata';
  return undefined;
}

export async function readArchive(b: Uint8Array): Promise<Archive | null> {
  const a = isZip(b) ? await unzip(b) : isTar(b) ? untar(b) : null;
  if (!a) return null;
  a.entries = a.entries.filter((e) => {
    const why = isJunk(e.path, e.data.length);
    if (why) a.skipped[why] = (a.skipped[why] ?? 0) + 1;
    return !why;
  });
  return a;
}
