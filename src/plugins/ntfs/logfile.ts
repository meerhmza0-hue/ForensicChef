/**
 * $LogFile reader: the two restart pages, every log record page (RCRD),
 * and every log record found in them. Operations are named, and the redo
 * and undo data are decoded where they hold a known structure (a file
 * record image, an index entry with a file name, duplicated file times).
 * Anything else stays as hex. All work is on a private copy with fixups.
 */
import type { Column } from '../../core/plugin';
import { latin1, utf16 } from '../../core/bytes';
import { filetimeToString } from '../../core/time';
import { applyFixups, attrName, dv, fileAttrNames, parseFileName, parseIndexEntry, parseStdInfo, hexCell, type FileName } from './structs';
import { parseFileRecord, preferredName } from './record';
import type { LazyTable } from './table';

export const OPS = [
  'Noop', 'CompensationLogRecord', 'InitializeFileRecordSegment', 'DeallocateFileRecordSegment',
  'WriteEndOfFileRecordSegment', 'CreateAttribute', 'DeleteAttribute', 'UpdateResidentValue',
  'UpdateNonresidentValue', 'UpdateMappingPairs', 'DeleteDirtyClusters', 'SetNewAttributeSizes',
  'AddIndexEntryRoot', 'DeleteIndexEntryRoot', 'AddIndexEntryAllocation', 'DeleteIndexEntryAllocation',
  'WriteEndOfIndexBuffer', 'SetIndexEntryVcnRoot', 'SetIndexEntryVcnAllocation', 'UpdateFileNameRoot',
  'UpdateFileNameAllocation', 'SetBitsInNonresidentBitMap', 'ClearBitsInNonresidentBitMap', 'HotFix',
  'EndTopLevelAction', 'PrepareTransaction', 'CommitTransaction', 'ForgetTransaction',
  'OpenNonresidentAttribute', 'OpenAttributeTableDump', 'AttributeNamesDump', 'DirtyPageTableDump',
  'TransactionTableDump', 'UpdateRecordDataRoot', 'UpdateRecordDataAllocation', 'UpdateRelativeDataInIndex',
  'UpdateRelativeDataInIndex2', 'ZeroEndOfFileRecord',
];

export function opName(n: number): string {
  return OPS[n] ?? `0x${n.toString(16).toUpperCase()}`;
}

/** Operations whose target is a FILE record in $MFT (so VCN + block offset give a record number). */
const MFT_TARGET = new Set([2, 3, 4, 5, 6, 7, 9, 0xb, 0xc, 0xd, 0x11, 0x13, 0x21, 0x25]);
/** Operations whose target is an index buffer ($INDEX_ALLOCATION). */
const INDEX_TARGET = new Set([0xe, 0xf, 0x10, 0x12, 0x14, 0x22, 0x23, 0x24]);

export interface RestartPage {
  offset: number;
  magic: string;
  fixupOk: boolean;
  chkdskLsn: bigint;
  systemPageSize: number;
  logPageSize: number;
  restartOffset: number;
  minor: number;
  major: number;
  currentLsn: bigint;
  logClients: number;
  clientFreeList: number;
  clientInUseList: number;
  flags: number;
  seqNumberBits: number;
  restartAreaLength: number;
  clientArrayOffset: number;
  fileSize: bigint;
  lastLsnDataLength: number;
  recordHeaderLength: number;
  logPageDataOffset: number;
  restartLogOpenCount: number;
  clients: { oldestLsn: bigint; clientRestartLsn: bigint; prev: number; next: number; seq: number; name: string }[];
}

export interface LogRecord {
  lsn: bigint;
  prevLsn: bigint;
  undoNextLsn: bigint;
  clientDataLength: number;
  clientSeq: number;
  clientIndex: number;
  recordType: number;
  transactionId: number;
  flags: number;
  /** File offset of the record header. */
  fileOffset: number;
  /** 'Log page' (normal area) or 'Buffer page' (copies Windows keeps at the start). */
  area: 'Log page' | 'Buffer page';
  spans: boolean;
  truncated: boolean;
  redoOp: number;
  undoOp: number;
  redoOffset: number;
  redoLength: number;
  undoOffset: number;
  undoLength: number;
  targetAttribute: number;
  lcnsToFollow: number;
  recordOffset: number;
  attributeOffset: number;
  clusterBlockOffset: number;
  targetVcn: bigint;
  lcns: bigint[];
  redo: Uint8Array;
  undo: Uint8Array;
  /** Whole client data for checkpoint records. */
  data: Uint8Array;
}

/** What the redo or undo bytes say, when they are a known structure. */
export interface Decoded {
  from: string;
  name?: string;
  parentEntry?: number;
  parentSeq?: number;
  fileEntry?: number;
  fileSeq?: number;
  times?: [bigint, bigint, bigint, bigint];
  timesFrom?: string;
  sizes?: string;
  attrs?: string;
  detail?: string;
}

export interface LogFileResult {
  restart: RestartPage[];
  pageSize: number;
  pages: number;
  bufferPages: number;
  badFixupPages: number;
  firstLogPage: number;
  records: LogRecord[];
  /** Records found in buffer pages that were the same as in the log pages. */
  duplicates: number;
}

function parseRestart(file: Uint8Array, offset: number): RestartPage | undefined {
  const magic = latin1(file.subarray(offset, offset + 4));
  if (magic !== 'RSTR' && magic !== 'CHKD') return undefined;
  const sys = dv(file).getUint32(offset + 0x10, true) || 4096;
  const { bytes, ok } = applyFixups(file.subarray(offset, offset + Math.min(sys, 0x10000)));
  const v = dv(bytes);
  const ra = v.getUint16(0x18, true);
  const p: RestartPage = {
    offset, magic, fixupOk: ok,
    chkdskLsn: v.getBigUint64(8, true),
    systemPageSize: v.getUint32(0x10, true),
    logPageSize: v.getUint32(0x14, true),
    restartOffset: ra,
    minor: v.getInt16(0x1a, true),
    major: v.getInt16(0x1c, true),
    currentLsn: v.getBigUint64(ra, true),
    logClients: v.getUint16(ra + 8, true),
    clientFreeList: v.getUint16(ra + 10, true),
    clientInUseList: v.getUint16(ra + 12, true),
    flags: v.getUint16(ra + 14, true),
    seqNumberBits: v.getUint32(ra + 16, true),
    restartAreaLength: v.getUint16(ra + 20, true),
    clientArrayOffset: v.getUint16(ra + 22, true),
    fileSize: v.getBigUint64(ra + 24, true),
    lastLsnDataLength: v.getUint32(ra + 32, true),
    recordHeaderLength: v.getUint16(ra + 36, true),
    logPageDataOffset: v.getUint16(ra + 38, true),
    restartLogOpenCount: v.getUint32(ra + 40, true),
    clients: [],
  };
  for (let c = 0; c < Math.min(p.logClients, 8); c++) {
    const o = ra + p.clientArrayOffset + c * 0xa0;
    if (o + 0x20 > bytes.length) break;
    const nl = v.getUint32(o + 0x1c, true);
    p.clients.push({
      oldestLsn: v.getBigUint64(o, true),
      clientRestartLsn: v.getBigUint64(o + 8, true),
      prev: v.getUint16(o + 16, true),
      next: v.getUint16(o + 18, true),
      seq: v.getUint16(o + 20, true),
      name: utf16(bytes.subarray(o + 0x20, o + 0x20 + Math.min(nl, 128))),
    });
  }
  return p;
}

export function isLogFile(head: Uint8Array): boolean {
  const m = latin1(head.subarray(0, 4));
  return (m === 'RSTR' || m === 'CHKD') && head.length >= 0x30;
}

/** Parse a whole $LogFile (64 MB on a default volume, so it is held in memory). */
export function parseLogFile(file: Uint8Array): LogFileResult {
  const restart: RestartPage[] = [];
  const r0 = parseRestart(file, 0);
  if (r0) restart.push(r0);
  const ps0 = r0?.systemPageSize || 4096;
  const r1 = parseRestart(file, ps0);
  if (r1) restart.push(r1);
  const best = [...restart].sort((a, b) => (a.currentLsn > b.currentLsn ? -1 : 1))[0];
  const pageSize = best?.logPageSize || 4096;
  const dataOff = best?.logPageDataOffset || 0x40;
  const seqBits = best?.seqNumberBits || 40;
  const offBits = 64 - seqBits;
  const offMask = (1n << BigInt(offBits)) - 1n;
  const lsnToOffset = (lsn: bigint) => Number((lsn & offMask) << 3n);
  const hdrLen = best?.recordHeaderLength || 0x30;

  // Private copy with every page's fixups applied.
  const fixed = new Uint8Array(file.length);
  fixed.set(file);
  const start = 2 * ps0;
  let pages = 0;
  let badFixupPages = 0;
  const home = new Map<number, number>(); // page offset -> the page it is a copy of
  let firstLogPage = -1;
  for (let p = start; p + pageSize <= file.length; p += pageSize) {
    if (latin1(file.subarray(p, p + 4)) !== 'RCRD') continue;
    pages++;
    const { bytes, ok } = applyFixups(file.subarray(p, p + pageSize));
    if (!ok) badFixupPages++;
    fixed.set(bytes, p);
    const lastLsn = dv(bytes).getBigUint64(8, true);
    const h = Math.floor(lsnToOffset(lastLsn) / pageSize) * pageSize;
    home.set(p, h);
    if (firstLogPage < 0 && h === p) firstLogPage = p;
  }
  if (firstLogPage < 0) firstLogPage = start;
  const fv = dv(fixed);
  const isBuffer = (p: number) => p < firstLogPage;
  let bufferPages = 0;
  for (const p of home.keys()) if (isBuffer(p)) bufferPages++;

  // Buffer pages by the log page they are a copy of.
  const bufferByHome = new Map<number, number>();
  for (const [p, h] of home) if (isBuffer(p)) bufferByHome.set(h, p);
  const passSpan = BigInt(file.length >> 3);

  /**
   * Copy `n` bytes of log data starting at file offset `o`, skipping page
   * headers. A continuation page is only used when its own LSN shows it
   * belongs to the same pass of the log as the record (`lsn`); otherwise the
   * record is reported as cut off rather than mixed with newer data.
   */
  const readLog = (o: number, n: number, buffer: boolean, lsn: bigint, homeOf: number): { bytes: Uint8Array; spans: boolean; truncated: boolean } => {
    const out = new Uint8Array(n);
    let got = 0;
    let pos = o;
    let spans = false;
    let curHome = homeOf;
    while (got < n) {
      const page = Math.floor(pos / pageSize) * pageSize;
      if (pos < page + dataOff) pos = page + dataOff;
      if (latin1(fixed.subarray(page, page + 4)) !== 'RCRD') return { bytes: out.subarray(0, got), spans, truncated: true };
      if (spans) {
        const last = fv.getBigUint64(page + 8, true);
        if (last < lsn || last - lsn >= passSpan) return { bytes: out.subarray(0, got), spans, truncated: true };
      }
      const take = Math.min(n - got, page + pageSize - pos);
      out.set(fixed.subarray(pos, pos + take), got);
      got += take;
      if (got >= n) break;
      spans = true;
      let nextHome = curHome + pageSize;
      if (nextHome + pageSize > file.length) nextHome = firstLogPage;
      curHome = nextHome;
      // A record in a buffer page continues in the buffer copy of the next log page, if there is one.
      const next = buffer ? bufferByHome.get(nextHome) ?? nextHome : nextHome;
      pos = next;
    }
    return { bytes: out, spans, truncated: false };
  };

  const records: LogRecord[] = [];
  const byLsn = new Map<bigint, LogRecord>();
  let duplicates = 0;
  const maxData = Math.min(file.length, 0x100000);
  for (const [p, h] of home) {
    const buffer = isBuffer(p);
    for (let pos = dataOff; pos + hdrLen <= pageSize; pos += 8) {
      const o = p + pos;
      const lsn = fv.getBigUint64(o, true);
      if (!lsn || lsnToOffset(lsn) !== h + pos) continue;
      const cdl = fv.getUint32(o + 0x18, true);
      const type = fv.getUint32(o + 0x20, true);
      if ((type !== 1 && type !== 2) || cdl > maxData) continue;
      const prev = fv.getBigUint64(o + 8, true);
      if (prev > lsn) continue;
      const body = readLog(o + hdrLen, cdl, buffer, lsn, h);
      const d = body.bytes;
      const dvv = dv(d);
      const u16 = (k: number) => (k + 2 <= d.length ? dvv.getUint16(k, true) : 0);
      const rec: LogRecord = {
        lsn, prevLsn: prev,
        undoNextLsn: fv.getBigUint64(o + 0x10, true),
        clientDataLength: cdl,
        clientSeq: fv.getUint16(o + 0x1c, true),
        clientIndex: fv.getUint16(o + 0x1e, true),
        recordType: type,
        transactionId: fv.getUint32(o + 0x24, true),
        flags: fv.getUint16(o + 0x28, true),
        fileOffset: o,
        area: buffer ? 'Buffer page' : 'Log page',
        spans: body.spans,
        truncated: body.truncated,
        redoOp: 0, undoOp: 0, redoOffset: 0, redoLength: 0, undoOffset: 0, undoLength: 0,
        targetAttribute: 0, lcnsToFollow: 0, recordOffset: 0, attributeOffset: 0, clusterBlockOffset: 0,
        targetVcn: 0n, lcns: [],
        redo: new Uint8Array(0), undo: new Uint8Array(0), data: d,
      };
      if (type === 1 && d.length >= 0x20) {
        rec.redoOp = u16(0); rec.undoOp = u16(2);
        rec.redoOffset = u16(4); rec.redoLength = u16(6);
        rec.undoOffset = u16(8); rec.undoLength = u16(10);
        rec.targetAttribute = u16(12); rec.lcnsToFollow = u16(14);
        rec.recordOffset = u16(16); rec.attributeOffset = u16(18);
        rec.clusterBlockOffset = u16(20);
        rec.targetVcn = dvv.getBigUint64(24, true);
        for (let k = 0; k < Math.min(rec.lcnsToFollow, 64) && 32 + k * 8 + 8 <= d.length; k++) rec.lcns.push(dvv.getBigUint64(32 + k * 8, true));
        rec.redo = d.subarray(rec.redoOffset, Math.min(d.length, rec.redoOffset + rec.redoLength));
        rec.undo = d.subarray(rec.undoOffset, Math.min(d.length, rec.undoOffset + rec.undoLength));
      }
      const seen = byLsn.get(lsn);
      if (seen) {
        if (buffer && sameBytes(seen.data, rec.data)) { duplicates++; continue; }
        if (!buffer && seen.area === 'Buffer page' && sameBytes(seen.data, rec.data)) {
          // Keep the copy in the normal log page.
          records[records.indexOf(seen)] = rec;
          byLsn.set(lsn, rec);
          duplicates++;
          continue;
        }
      }
      byLsn.set(lsn, rec);
      records.push(rec);
    }
  }
  records.sort((a, b) => (a.lsn < b.lsn ? -1 : a.lsn > b.lsn ? 1 : a.area === 'Log page' ? -1 : 1));
  return { restart, pageSize, pages, bufferPages, badFixupPages, firstLogPage, records, duplicates };
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function fromFn(fn: FileName, from: string): Decoded {
  return {
    from, name: fn.name, parentEntry: fn.parent.entry, parentSeq: fn.parent.seq,
    times: [fn.created, fn.modified, fn.recordChanged, fn.accessed], timesFrom: '$FILE_NAME',
    sizes: `allocated ${fn.allocatedSize}, real ${fn.realSize}`, attrs: fileAttrNames(fn.flags),
  };
}

/** Decode redo or undo bytes for one operation. */
export function decodeOp(op: number, b: Uint8Array, which: 'redo' | 'undo'): Decoded | undefined {
  if (!b.length) return undefined;
  const from = which === 'redo' ? 'Redo data' : 'Undo data';
  switch (op) {
    case 2: { // InitializeFileRecordSegment: a FILE record image
      const r = parseFileRecord(b, false);
      if (!r) return undefined;
      const fn = preferredName(r.fns);
      const d: Decoded = fn ? fromFn(fn, `${from}: file record image`) : { from: `${from}: file record image` };
      d.detail = `${r.recordNumber !== undefined ? `record number ${r.recordNumber}, ` : ''}sequence ${r.seq}, flags ${r.flags & 1 ? 'in use' : 'not in use'}${r.flags & 2 ? ', directory' : ''}, attributes: ${r.attrs.map((a) => attrName(a.type) + (a.name ? `:${a.name}` : '')).join(', ')}`;
      if (r.si) { d.times = [r.si.created, r.si.modified, r.si.recordChanged, r.si.accessed]; d.timesFrom = '$STANDARD_INFORMATION'; }
      if (r.fns.length > 1) d.name = r.fns.map((f) => f.name).join(' / ');
      return d;
    }
    case 5: case 6: { // CreateAttribute / DeleteAttribute: an attribute record
      if (b.length < 16) return undefined;
      const v = dv(b);
      const type = v.getUint32(0, true);
      const nonRes = b[8] !== 0;
      const nl = b[9];
      const no = v.getUint16(10, true);
      const an = nl && no + nl * 2 <= b.length ? utf16(b.subarray(no, no + nl * 2)) : '';
      const d: Decoded = { from: `${from}: attribute record`, detail: `${attrName(type)}${an ? `:${an}` : ''}${nonRes ? ' (non-resident)' : ' (resident)'}` };
      if (!nonRes && b.length >= 0x18) {
        const vo = v.getUint16(20, true);
        const vl = v.getUint32(16, true);
        if (type === 0x30) { const fn = parseFileName(b, vo, vl); if (fn) return { ...fromFn(fn, d.from), detail: d.detail }; }
        if (type === 0x10) { const si = parseStdInfo(b, vo, vl); if (si) { d.times = [si.created, si.modified, si.recordChanged, si.accessed]; d.timesFrom = '$STANDARD_INFORMATION'; d.attrs = fileAttrNames(si.flags); } }
      }
      return d;
    }
    case 0xc: case 0xd: case 0xe: case 0xf: { // index entry with a $FILE_NAME key
      const e = parseIndexEntry(b, 0);
      if (!e?.fn) return undefined;
      const d = fromFn(e.fn, `${from}: index entry`);
      d.fileEntry = e.file.entry;
      d.fileSeq = e.file.seq;
      return d;
    }
    case 0x13: case 0x14: { // UpdateFileNameRoot / Allocation: duplicated information
      if (b.length < 0x38) return undefined;
      const v = dv(b);
      return {
        from: `${from}: file name times`,
        times: [v.getBigUint64(0, true), v.getBigUint64(8, true), v.getBigUint64(16, true), v.getBigUint64(24, true)],
        timesFrom: 'index copy of $FILE_NAME',
        sizes: `allocated ${v.getBigUint64(32, true)}, real ${v.getBigUint64(40, true)}`,
        attrs: fileAttrNames(v.getUint32(48, true)),
      };
    }
    case 0xb: { // SetNewAttributeSizes
      if (b.length < 24) return undefined;
      const v = dv(b);
      return { from: `${from}: attribute sizes`, sizes: `allocated ${v.getBigUint64(0, true)}, valid data ${v.getBigUint64(8, true)}, file size ${v.getBigUint64(16, true)}` };
    }
  }
  return undefined;
}

const T = (s: string) => `${s} (UTC)`;

export const LOG_COLUMNS: Column[] = [
  { key: 'lsn', label: 'LSN', mono: true },
  { key: 'redoOp', label: 'Redo operation' },
  { key: 'undoOp', label: 'Undo operation' },
  { key: 'mftRecord', label: 'MFT record', mono: true },
  { key: 'name', label: 'File name (decoded)' },
  { key: 'fileRef', label: 'File entry / seq (decoded)', mono: true },
  { key: 'parent', label: 'Parent entry / seq (decoded)', mono: true },
  { key: 'parentPath', label: 'Parent path (from $MFT)' },
  { key: 'timesFrom', label: 'Times from' },
  { key: 'c', label: T('Created'), mono: true },
  { key: 'm', label: T('Modified'), mono: true },
  { key: 'r', label: T('Record changed'), mono: true },
  { key: 'a', label: T('Accessed'), mono: true },
  { key: 'path', label: 'Path of that record now ($MFT)' },
  { key: 'sizes', label: 'Sizes (decoded)' },
  { key: 'attrs', label: 'File attributes (decoded)' },
  { key: 'decodedFrom', label: 'Decoded from' },
  { key: 'detail', label: 'Decoded details' },
  { key: 'txn', label: 'Transaction', mono: true },
  { key: 'prev', label: 'Previous LSN', mono: true },
  { key: 'undoNext', label: 'Undo next LSN', mono: true },
  { key: 'type', label: 'Record type' },
  { key: 'targetAttr', label: 'Target attribute', mono: true },
  { key: 'vcn', label: 'Target VCN', mono: true },
  { key: 'cbo', label: 'Cluster block offset', mono: true },
  { key: 'recOff', label: 'Record offset', mono: true },
  { key: 'attrOff', label: 'Attribute offset', mono: true },
  { key: 'lcns', label: 'LCNs', mono: true },
  { key: 'redoLen', label: 'Redo length', mono: true },
  { key: 'redo', label: 'Redo data', mono: true },
  { key: 'undoLen', label: 'Undo length', mono: true },
  { key: 'undo', label: 'Undo data', mono: true },
  { key: 'where', label: 'Found in' },
  { key: 'offset', label: 'File offset', mono: true },
  { key: 'note', label: 'Note' },
];

export interface LogLookup {
  path(entry: number): string;
  parentPath(entry: number, seq: number): string;
}

export class LogTable implements LazyTable {
  readonly id = 'logfile';
  readonly name = '$LogFile records';
  readonly description = 'Every log record found in the log pages, oldest LSN first. Names and times are decoded from the redo and undo data where it holds a known structure.';
  readonly columns = LOG_COLUMNS;
  notes: string[] = [];
  private decoded: (Decoded | null | undefined)[] = [];
  lookup?: LogLookup;

  constructor(readonly res: LogFileResult, readonly recordSize = 1024, readonly clusterSize = 4096, readonly sizesKnown = false) {
    this.notes.push('Records are read where they sit in the log; the log is circular, so older passes can survive next to newer ones. Nothing is replayed or applied.');
    if (!sizesKnown) this.notes.push('MFT record numbers use 4,096-byte clusters and 1,024-byte records (the usual values). Load $Boot with it to use the volume\'s own values.');
    if (res.duplicates) this.notes.push(`${res.duplicates.toLocaleString('en-US')} records in the buffer pages were identical to the same LSN in the log pages and are listed once.`);
  }

  get count() {
    return this.res.records.length;
  }

  mftRecord(r: LogRecord): number | undefined {
    if (r.recordType !== 1 || !MFT_TARGET.has(r.redoOp) && !MFT_TARGET.has(r.undoOp)) return undefined;
    return Math.floor((Number(r.targetVcn) * this.clusterSize + r.clusterBlockOffset * 512) / this.recordSize);
  }

  dec(i: number): Decoded | undefined {
    let d = this.decoded[i];
    if (d === undefined) {
      const r = this.res.records[i];
      d = r.recordType === 1 ? decodeOp(r.redoOp, r.redo, 'redo') ?? decodeOp(r.undoOp, r.undo, 'undo') ?? null : null;
      this.decoded[i] = d;
    }
    return d ?? undefined;
  }

  cell(i: number, key: string): string {
    const r = this.res.records[i];
    const client = r.recordType === 1;
    const d = this.dec(i);
    const hx = (n: bigint) => (n ? '0x' + n.toString(16).toUpperCase() : '');
    switch (key) {
      case 'lsn': return hx(r.lsn);
      case 'prev': return hx(r.prevLsn);
      case 'undoNext': return hx(r.undoNextLsn);
      case 'txn': return r.transactionId ? '0x' + r.transactionId.toString(16).toUpperCase() : '';
      case 'type': return r.recordType === 1 ? 'Client record' : 'Checkpoint (client restart)';
      case 'redoOp': return client ? opName(r.redoOp) : '';
      case 'undoOp': return client ? opName(r.undoOp) : '';
      case 'mftRecord': { const m = this.mftRecord(r); return m === undefined ? '' : String(m); }
      case 'path': { const m = this.mftRecord(r); return m !== undefined && this.lookup ? this.lookup.path(m) : ''; }
      case 'name': return d?.name ?? '';
      case 'fileRef': return d?.fileEntry !== undefined ? `${d.fileEntry} / ${d.fileSeq}` : '';
      case 'parent': return d?.parentEntry !== undefined ? `${d.parentEntry} / ${d.parentSeq}` : '';
      case 'parentPath': return d?.parentEntry !== undefined && this.lookup ? this.lookup.parentPath(d.parentEntry, d.parentSeq!) : '';
      case 'timesFrom': return d?.timesFrom ?? '';
      case 'c': return d?.times ? filetimeToString(d.times[0]) : '';
      case 'm': return d?.times ? filetimeToString(d.times[1]) : '';
      case 'r': return d?.times ? filetimeToString(d.times[2]) : '';
      case 'a': return d?.times ? filetimeToString(d.times[3]) : '';
      case 'sizes': return d?.sizes ?? '';
      case 'attrs': return d?.attrs ?? '';
      case 'decodedFrom': return d?.from ?? '';
      case 'detail': return d?.detail ?? '';
      case 'targetAttr': return client ? '0x' + r.targetAttribute.toString(16).toUpperCase() : '';
      case 'vcn': return client ? r.targetVcn.toString() : '';
      case 'cbo': return client ? String(r.clusterBlockOffset) : '';
      case 'recOff': return client ? '0x' + r.recordOffset.toString(16).toUpperCase() : '';
      case 'attrOff': return client ? '0x' + r.attributeOffset.toString(16).toUpperCase() : '';
      case 'lcns': return r.lcns.map((x) => x.toString()).join(', ');
      case 'redoLen': return client ? String(r.redoLength) : '';
      case 'redo': return client ? hexCell(r.redo) : '';
      case 'undoLen': return client ? String(r.undoLength) : '';
      case 'undo': return client ? hexCell(r.undo) : hexCell(r.data);
      case 'where': return r.area;
      case 'offset': return '0x' + r.fileOffset.toString(16).toUpperCase();
      case 'note': {
        const out: string[] = [];
        if (r.spans) out.push('Continues on the next page');
        if (r.truncated) out.push('Cut off: the rest is not in a readable page');
        if (client && INDEX_TARGET.has(r.redoOp)) out.push('Target is a directory index buffer, not a file record');
        return out.join('; ');
      }
    }
    return '';
  }

  readonly searchHint = 'Search names, operations, LSNs, paths. Enter';

  searchText(i: number): string {
    const d = this.dec(i);
    return `${d?.name ?? ''}\u0001${this.cell(i, 'redoOp')}\u0001${this.cell(i, 'undoOp')}\u0001${this.cell(i, 'lsn')}\u0001${this.cell(i, 'mftRecord')}\u0001${this.cell(i, 'path')}`;
  }

  times(i: number): string[] {
    return ['c', 'm', 'r', 'a'].map((k) => this.cell(i, k)).filter(Boolean);
  }

  sortKey(i: number, key: string): number | string | bigint | undefined {
    const r = this.res.records[i];
    if (key === 'lsn') return r.lsn;
    if (key === 'mftRecord') return this.mftRecord(r);
    if (key === 'txn') return r.transactionId;
    if (['c', 'm', 'r', 'a'].includes(key)) { const d = this.dec(i); return d?.times ? d.times['cmra'.indexOf(key)] || undefined : undefined; }
    return this.cell(i, key) || undefined;
  }
}
