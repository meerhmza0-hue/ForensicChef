/**
 * Apply registry transaction logs (.LOG / .LOG1 / .LOG2) to an in-memory
 * COPY of a hive. The original hive bytes and the log bytes are only read.
 *
 * Supports the new format (Windows 8.1 and later, "HvLE" entries protected
 * by Marvin32 hashes) and the old format (a "DIRT" dirty-page bitmap).
 */
import { ByteReader } from '../../core/bytes';
import { BASE_BLOCK_SIZE, baseBlockChecksum, parseBaseBlock, type BaseBlock } from './hive';
import { marvin32 } from './marvin';

export interface LogInput {
  name: string;
  bytes: Uint8Array;
}

export interface LogReport {
  name: string;
  format: 'new' | 'old' | 'empty' | 'invalid';
  baseSeq?: number;
  entries: number;
  validEntries: number;
  note: string;
}

export interface RecoveryResult {
  /** The reconstructed hive (a new buffer) or undefined if nothing applied. */
  bytes?: Uint8Array;
  applied: boolean;
  entriesApplied: number;
  pagesApplied: number;
  logsUsed: string[];
  reports: LogReport[];
  messages: string[];
}

interface DirtyPage {
  /** Offset relative to the start of hive bins data. */
  offset: number;
  size: number;
  /** Absolute offset of the page bytes inside the log. */
  src: number;
}

interface LogEntry {
  log: string;
  seq: number;
  hbinsSize: number;
  pages: DirtyPage[];
  bytes: Uint8Array;
}

function align(n: number, a: number) {
  return Math.ceil(n / a) * a;
}

function readNewFormat(log: LogInput, r: ByteReader, report: LogReport): LogEntry[] {
  const out: LogEntry[] = [];
  let off = 512;
  while (off + 40 <= r.length) {
    if (r.ascii(off, 4) !== 'HvLE') break;
    report.entries += 1;
    const size = r.u32(off + 4);
    if (size < 40 || size % 512 !== 0 || off + size > r.length) {
      report.note = `Entry at ${off} has an invalid size; later entries ignored`;
      break;
    }
    const seq = r.u32(off + 0x0c);
    const hbinsSize = r.u32(off + 0x10);
    const pageCount = r.u32(off + 0x14);
    const hash1 = r.u64(off + 0x18);
    const hash2 = r.u64(off + 0x20);
    if (marvin32(r.slice(off, 32)) !== hash2 || marvin32(r.slice(off + 40, size - 40)) !== hash1) {
      report.note = `Entry with sequence ${seq} failed its hash check; it and later entries are ignored`;
      break;
    }
    const pages: DirtyPage[] = [];
    let src = off + 40 + pageCount * 8;
    let ok = true;
    for (let i = 0; i < pageCount; i++) {
      const pOff = r.u32(off + 40 + i * 8);
      const pSize = r.u32(off + 44 + i * 8);
      if (src + pSize > off + size) {
        ok = false;
        break;
      }
      pages.push({ offset: pOff, size: pSize, src });
      src += pSize;
    }
    if (!ok) {
      report.note = `Entry with sequence ${seq} references pages outside itself; ignored`;
      break;
    }
    report.validEntries += 1;
    out.push({ log: log.name, seq, hbinsSize, pages, bytes: log.bytes });
    off += size;
  }
  return out;
}

function readOldFormat(log: LogInput, r: ByteReader, base: BaseBlock, report: LogReport): LogEntry[] {
  const hbinsSize = base.hbinsSize;
  const bitmapLen = Math.floor(hbinsSize / 4096);
  if (!r.inBounds(516, bitmapLen)) {
    report.note = 'Dirty vector is truncated';
    return [];
  }
  const pages: DirtyPage[] = [];
  let src = align(512 + 4 + bitmapLen, 512);
  for (let bit = 0; bit < bitmapLen * 8; bit++) {
    if ((r.u8(516 + (bit >> 3)) >> (bit & 7)) & 1) {
      if (src + 512 > r.length) {
        report.note = 'Dirty pages are truncated';
        break;
      }
      pages.push({ offset: bit * 512, size: 512, src });
      src += 512;
    }
  }
  report.entries = 1;
  report.validEntries = pages.length ? 1 : 0;
  return pages.length ? [{ log: log.name, seq: base.primarySeq, hbinsSize, pages, bytes: log.bytes }] : [];
}

/**
 * Reconstruct the hive state the logs describe. Returns a new buffer; the
 * inputs are never modified.
 */
export function applyTransactionLogs(hiveBytes: Uint8Array, logs: LogInput[]): RecoveryResult {
  const result: RecoveryResult = {
    applied: false,
    entriesApplied: 0,
    pagesApplied: 0,
    logsUsed: [],
    reports: [],
    messages: [],
  };
  const hr = new ByteReader(hiveBytes);
  const hiveBase = parseBaseBlock(hr);

  const newEntries: LogEntry[] = [];
  const oldEntries: LogEntry[] = [];
  let fallbackBase: { log: LogInput; base: BaseBlock } | undefined;

  for (const log of logs) {
    const r = new ByteReader(log.bytes);
    const report: LogReport = { name: log.name, format: 'invalid', entries: 0, validEntries: 0, note: '' };
    result.reports.push(report);
    if (log.bytes.length === 0) {
      report.format = 'empty';
      report.note = 'Log file is empty';
      continue;
    }
    if (log.bytes.length < 512 + 4) {
      report.note = 'Log file is too small';
      continue;
    }
    const base = parseBaseBlock(r);
    report.baseSeq = base.primarySeq;
    if (!base.signatureOk || !base.checksumOk) {
      report.note = 'Log base block is invalid';
      continue;
    }
    if (!fallbackBase || base.primarySeq > fallbackBase.base.primarySeq) fallbackBase = { log, base };
    const magic = r.ascii(512, 4);
    if (magic === 'HvLE') {
      report.format = 'new';
      newEntries.push(...readNewFormat(log, r, report));
    } else if (magic === 'DIRT') {
      report.format = 'old';
      oldEntries.push(...readOldFormat(log, r, base, report));
    } else {
      report.format = 'empty';
      report.note = 'Log holds no entries';
    }
    if (!report.note) report.note = `${report.validEntries} valid entr${report.validEntries === 1 ? 'y' : 'ies'}`;
  }

  if (!hiveBase.dirty) {
    result.messages.push('Hive is not dirty (sequence numbers match); transaction logs are not needed.');
    return result;
  }

  // Choose the starting base block: the hive's own, or a log's if the hive's is damaged.
  let baseSource = hiveBytes.subarray(0, 512);
  let startSeq = hiveBase.secondarySeq;
  if (!hiveBase.checksumOk) {
    if (!fallbackBase) {
      result.messages.push('Hive base block is damaged and no log has a valid base block.');
      return result;
    }
    baseSource = fallbackBase.log.bytes.subarray(0, 512);
    startSeq = fallbackBase.base.secondarySeq;
    result.messages.push(`Hive base block is damaged; using the base block from ${fallbackBase.log.name}.`);
  }

  // New format: apply contiguous sequence numbers starting at the hive's secondary sequence.
  let plan: LogEntry[] = [];
  if (newEntries.length) {
    const bySeq = new Map<number, LogEntry>();
    for (const e of newEntries) if (e.seq >= startSeq) bySeq.set(e.seq, e);
    const seqs = [...bySeq.keys()].sort((a, b) => a - b);
    if (seqs.length) {
      let expect = seqs[0];
      if (expect !== startSeq) {
        result.messages.push(`First log entry has sequence ${expect}; hive expects ${startSeq}. Applying from ${expect}.`);
      }
      for (const s of seqs) {
        if (s !== expect) {
          result.messages.push(`Gap in log sequence after ${expect - 1}; later entries are not applied.`);
          break;
        }
        plan.push(bySeq.get(s)!);
        expect += 1;
      }
    }
  } else if (oldEntries.length) {
    plan = oldEntries.filter((e) => e.seq >= startSeq).slice(-1);
  }

  if (!plan.length) {
    result.messages.push('Hive is dirty, but the logs hold no entries newer than the hive.');
    return result;
  }

  const finalSize = BASE_BLOCK_SIZE + plan[plan.length - 1].hbinsSize;
  const maxNeeded = Math.max(
    finalSize,
    ...plan.flatMap((e) => e.pages.map((p) => BASE_BLOCK_SIZE + p.offset + p.size)),
  );
  // Work on a fresh buffer. The original hive is copied in, never touched.
  const out = new Uint8Array(Math.max(hiveBytes.length, maxNeeded));
  out.set(hiveBytes);
  out.set(baseSource, 0);

  const used = new Set<string>();
  for (const e of plan) {
    for (const p of e.pages) {
      out.set(e.bytes.subarray(p.src, p.src + p.size), BASE_BLOCK_SIZE + p.offset);
      result.pagesApplied += 1;
    }
    result.entriesApplied += 1;
    used.add(e.log);
  }

  // Update the copy's base block so it describes a clean hive.
  const last = plan[plan.length - 1];
  const v = new DataView(out.buffer, out.byteOffset, out.byteLength);
  const newSeq = (last.seq + 1) >>> 0;
  v.setUint32(4, newSeq, true);
  v.setUint32(8, newSeq, true);
  v.setUint32(0x28, last.hbinsSize, true);
  v.setUint32(0x1fc, baseBlockChecksum(new ByteReader(out)), true);

  result.bytes = out.subarray(0, Math.max(finalSize, BASE_BLOCK_SIZE));
  result.applied = true;
  result.logsUsed = [...used];
  result.messages.push(
    `Applied ${result.entriesApplied} log entr${result.entriesApplied === 1 ? 'y' : 'ies'} (${result.pagesApplied} pages) from ${result.logsUsed.join(', ')} to an in-memory copy.`,
  );
  return result;
}
