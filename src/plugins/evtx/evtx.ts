/**
 * EVTX file reader (Windows XML Event Log, format 3.x), written fresh from
 * the libyal format notes. Only reads the bytes it is given.
 *
 * Layout: a 4 KiB file header, then 64 KiB chunks. Each chunk has a 512
 * byte header (with string and template tables) and event records. Every
 * chunk that carries the "ElfChnk" signature is read, also chunks past the
 * header's chunk count (a log copied while in use often has a header that
 * lags behind its chunks), which is what EvtxECmd does too.
 *
 * Recovery (john, 2026-12-04): event records are also searched for in the
 * space no live record uses: the unused end of each chunk, regions with no
 * valid chunk header, and the file header's unused bytes. A candidate must
 * have the record signature, a plausible size and the matching size copy
 * at its end. Those records are kept apart and shown as "recovered".
 */
import { crc32 } from '../prefetch/xpress';
import { filetimeToString } from '../../core/time';
import { BinXmlError, ChunkCtx, decodeRecord, nodeText, type XElement, type XNode } from './binxml';

export const FILE_SIG = 'ElfFile\u0000';
const CHUNK_SIG = 'ElfChnk\u0000';
const HEADER_SIZE = 4096;
const CHUNK_SIZE = 65536;
const REC_SIG = 0x00002a2a;

export interface EvtxHeader {
  firstChunk: bigint;
  lastChunk: bigint;
  nextRecordId: bigint;
  headerSize: number;
  minor: number;
  major: number;
  blockSize: number;
  chunkCount: number;
  flags: number;
  crcStored: number;
  crcCalc: number;
}

export interface ChunkInfo {
  index: number;
  offset: number;
  valid: boolean;
  firstRecNum?: bigint;
  lastRecNum?: bigint;
  firstRecId?: bigint;
  lastRecId?: bigint;
  freeOffset?: number;
  headerCrcOk?: boolean;
  dataCrcOk?: boolean;
  records: number;
  recovered: number;
  /** Past the chunk count in the file header. */
  beyondHeader: boolean;
}

export interface EvtRecord {
  /** Record id from the record header. */
  recordId: bigint;
  /** Record header written time, decoded as stored. */
  written: string;
  /** Absolute offset of the record in the file. */
  offset: number;
  size: number;
  chunk: number;
  /** Ordered field list: [name, value]. */
  fields: [string, string][];
  error?: string;
  recovered?: { where: string; sameAsLive?: bigint };
  /** Re-decode the full XML tree (on demand, to save memory). */
  tree(): XNode[];
  bytes(): Uint8Array;
}

export interface EvtxParsed {
  header: EvtxHeader;
  chunks: ChunkInfo[];
  records: EvtRecord[];
  recovered: EvtRecord[];
  warnings: string[];
}

const ascii = (b: Uint8Array, o: number, n: number) => String.fromCharCode(...b.subarray(o, o + n));

export function looksLikeEvtx(head: Uint8Array): boolean {
  return head.length >= 8 && ascii(head, 0, 8) === FILE_SIG;
}

export function parseEvtx(bytes: Uint8Array): EvtxParsed {
  if (!looksLikeEvtx(bytes)) throw new Error('Not an EVTX file (no "ElfFile" signature)');
  if (bytes.length < 128) throw new Error('File is shorter than the EVTX header');
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const header: EvtxHeader = {
    firstChunk: dv.getBigUint64(8, true),
    lastChunk: dv.getBigUint64(16, true),
    nextRecordId: dv.getBigUint64(24, true),
    headerSize: dv.getUint32(32, true),
    minor: dv.getUint16(36, true),
    major: dv.getUint16(38, true),
    blockSize: dv.getUint16(40, true),
    chunkCount: dv.getUint16(42, true),
    flags: dv.getUint32(120, true),
    crcStored: dv.getUint32(124, true),
    crcCalc: crc32([bytes.subarray(0, 120)]),
  };
  const warnings: string[] = [];
  if (header.crcCalc !== header.crcStored) warnings.push('File header checksum does not match');

  const chunks: ChunkInfo[] = [];
  const records: EvtRecord[] = [];
  const recovered: EvtRecord[] = [];
  /** [start, end) byte ranges already used by live records or chunk headers. */
  const used: [number, number][] = [[0, Math.min(128, bytes.length)]];
  const contexts: ChunkCtx[] = [];

  const nChunks = Math.floor((bytes.length - HEADER_SIZE) / CHUNK_SIZE);
  for (let i = 0; i < nChunks; i++) {
    const off = HEADER_SIZE + i * CHUNK_SIZE;
    const cb = bytes.subarray(off, off + CHUNK_SIZE);
    const ctx = new ChunkCtx(cb);
    contexts[i] = ctx;
    const info: ChunkInfo = { index: i, offset: off, valid: ascii(cb, 0, 8) === CHUNK_SIG, records: 0, recovered: 0, beyondHeader: i >= header.chunkCount };
    chunks.push(info);
    if (!info.valid) continue;
    const cv = ctx.view;
    info.firstRecNum = cv.getBigUint64(8, true);
    info.lastRecNum = cv.getBigUint64(16, true);
    info.firstRecId = cv.getBigUint64(24, true);
    info.lastRecId = cv.getBigUint64(32, true);
    const freeOffset = cv.getUint32(48, true);
    info.freeOffset = freeOffset;
    info.headerCrcOk = crc32([cb.subarray(0, 120), cb.subarray(128, 512)]) === cv.getUint32(124, true);
    const end = Math.min(Math.max(freeOffset, 512), CHUNK_SIZE);
    info.dataCrcOk = crc32([cb.subarray(512, end)]) === cv.getUint32(52, true);
    used.push([off, off + 512]);
    let p = 512;
    while (p + 28 <= end) {
      if (cv.getUint32(p, true) !== REC_SIG) break;
      const size = cv.getUint32(p + 4, true);
      if (size < 28 || p + size > CHUNK_SIZE || cv.getUint32(p + size - 4, true) !== size) break;
      records.push(makeRecord(bytes, ctx, i, off, p, size));
      info.records++;
      used.push([off + p, off + p + size]);
      p += size;
    }
  }
  if (bytes.length > HEADER_SIZE + nChunks * CHUNK_SIZE) warnings.push(`${bytes.length - HEADER_SIZE - nChunks * CHUNK_SIZE} bytes after the last whole chunk`);

  // ----- recovery: scan every byte range no live record or header uses -----
  used.sort((a, b) => a[0] - b[0]);
  const gaps: [number, number][] = [];
  let at = 0;
  for (const [s, e] of used) {
    if (s > at) gaps.push([at, s]);
    at = Math.max(at, e);
  }
  if (at < bytes.length) gaps.push([at, bytes.length]);
  const liveById = new Map<bigint, EvtRecord>();
  for (const r of records) liveById.set(r.recordId, r);
  for (const [gs, ge] of gaps) {
    let p = gs;
    while (p + 28 <= ge) {
      if (dv.getUint32(p, true) !== REC_SIG) { p++; continue; }
      const size = dv.getUint32(p + 4, true);
      // A record never spans two chunks; keep it inside this gap and its chunk.
      const ci = p >= HEADER_SIZE ? Math.floor((p - HEADER_SIZE) / CHUNK_SIZE) : -1;
      const chunkEnd = ci >= 0 ? HEADER_SIZE + (ci + 1) * CHUNK_SIZE : HEADER_SIZE;
      if (size < 32 || p + size > ge || p + size > chunkEnd || dv.getUint32(p + size - 4, true) !== size) { p++; continue; }
      let where: string;
      let rec: EvtRecord;
      if (ci >= 0 && ci < nChunks) {
        const info = chunks[ci];
        const coff = HEADER_SIZE + ci * CHUNK_SIZE;
        where = info.valid ? `Unused space of chunk ${ci}` : `Chunk ${ci} (no valid chunk header)`;
        rec = makeRecord(bytes, contexts[ci], ci, coff, p - coff, size);
        info.recovered++;
      } else {
        where = ci < 0 ? 'File header unused space' : 'After the last whole chunk';
        // No chunk to resolve names or templates against: decode within a window of its own.
        const win = new ChunkCtx(bytes.subarray(p, p + size));
        rec = makeRecord(bytes, win, ci, p, 0, size);
      }
      const live = liveById.get(rec.recordId);
      const same = live && live.size === rec.size && equalBytes(live.bytes(), rec.bytes());
      rec.recovered = { where, sameAsLive: same ? live!.recordId : undefined };
      // A byte-for-byte copy of a live record can only be decoded with the
      // templates of the chunk it was written in: take the live record's fields.
      if (same && rec.error && !live!.error) {
        rec.fields = live!.fields;
        rec.error = undefined;
        rec.tree = live!.tree;
      }
      recovered.push(rec);
      p += size;
    }
  }
  return { header, chunks, records, recovered, warnings };
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function makeRecord(file: Uint8Array, ctx: ChunkCtx, chunk: number, chunkOff: number, p: number, size: number): EvtRecord {
  const v = ctx.view;
  const recordId = v.getBigUint64(p + 8, true);
  const written = filetimeToString(v.getBigUint64(p + 16, true));
  const abs = chunkOff + p;
  let fields: [string, string][] = [];
  let error: string | undefined;
  const tree = () => decodeRecord(ctx, p + 24, p + size - 4);
  try {
    fields = extractFields(tree());
  } catch (e) {
    error = e instanceof BinXmlError || e instanceof RangeError ? `Event XML could not be decoded: ${e.message}` : String(e);
  }
  return { recordId, written, offset: abs, size, chunk, fields, error, tree, bytes: () => file.subarray(abs, abs + size) };
}

const child = (el: XElement, name: string) => el.children.find((c): c is XElement => c.t === 'el' && c.name === name);
const attr = (el: XElement | undefined, name: string) => el?.attrs.find((a) => a.name === name)?.value;
const textOf = (el: XElement | undefined) => (el ? el.children.map(nodeText).join('') : undefined);

/**
 * Field list of one event: the System block first (fixed names), then
 * every EventData / UserData item by its name. Unnamed EventData items are
 * named Data[1], Data[2]…; a name already used gets "EventData." in front.
 */
export function extractFields(nodes: XNode[]): [string, string][] {
  const out: [string, string][] = [];
  const ev = nodes.find((n): n is XElement => n.t === 'el');
  if (!ev) return out;
  const put = (k: string, v: string | undefined) => { if (v !== undefined) out.push([k, v]); };
  const sys = child(ev, 'System');
  if (sys) {
    const prov = child(sys, 'Provider');
    put('Provider', attr(prov, 'Name'));
    put('ProviderGuid', attr(prov, 'Guid'));
    put('EventSourceName', attr(prov, 'EventSourceName'));
    const eid = child(sys, 'EventID');
    put('EventID', textOf(eid));
    put('Qualifiers', attr(eid, 'Qualifiers'));
    for (const k of ['Version', 'Level', 'Task', 'Opcode', 'Keywords']) put(k, textOf(child(sys, k)));
    put('TimeCreated', attr(child(sys, 'TimeCreated'), 'SystemTime'));
    put('EventRecordID', textOf(child(sys, 'EventRecordID')));
    const cor = child(sys, 'Correlation');
    put('ActivityID', attr(cor, 'ActivityID'));
    put('RelatedActivityID', attr(cor, 'RelatedActivityID'));
    const ex = child(sys, 'Execution');
    if (ex) for (const a of ex.attrs) put(a.name, a.value);
    put('Channel', textOf(child(sys, 'Channel')));
    put('Computer', textOf(child(sys, 'Computer')));
    put('UserID', attr(child(sys, 'Security'), 'UserID'));
  }
  const taken = new Set(out.map(([k]) => k.toLowerCase()));
  const add = (k: string, v: string) => {
    let name = taken.has(k.toLowerCase()) ? `EventData.${k}` : k;
    let n = 2;
    while (taken.has(name.toLowerCase())) name = `${k}#${n++}`;
    taken.add(name.toLowerCase());
    out.push([name, v]);
  };
  const ed = child(ev, 'EventData');
  if (ed) {
    let unnamed = 0;
    for (const c of ed.children) {
      if (c.t !== 'el') continue;
      if (c.name === 'Data') {
        const nm = attr(c, 'Name');
        add(nm ?? `Data[${++unnamed}]`, textOf(c) ?? '');
      } else add(c.name, textOf(c) ?? '');
    }
  }
  const walk = (el: XElement) => {
    const kids = el.children.filter((c): c is XElement => c.t === 'el');
    if (!kids.length) { add(el.name, textOf(el) ?? ''); return; }
    for (const k of kids) walk(k);
  };
  // UserData, and any other block Windows writes beside System and
  // EventData (ProcessingErrorData, DebugData, BinaryEventData…).
  for (const c of ev.children) {
    if (c.t !== 'el' || c.name === 'System' || c.name === 'EventData' || c.name === 'RenderingInfo') continue;
    if (c.name === 'UserData') { for (const k of c.children) if (k.t === 'el') walk(k); }
    else walk(c);
  }
  return out;
}
