/**
 * $MFT reader. The file is read in 16 MB slices (never whole), hashed in the
 * same pass, and kept as compact columns: one row per file name ($FILE_NAME
 * attribute, short DOS names folded into the long name's row) and one row
 * per alternate data stream, like MFTECmd. Cells are built when shown.
 */
import type { Column, EvidenceFile } from '../../core/plugin';
import { Sha256, SLICE } from '../../core/hash';
import { filetimeToString } from '../../core/time';
import { fileAttrNames, flagNames, NAMESPACES } from './structs';
import { parseFileRecord, preferredName, type FileRecord } from './record';
import { Grow, type LazyTable } from './table';

const T = (s: string) => `${s} (UTC)`;

export const MFT_COLUMNS: Column[] = [
  { key: 'entry', label: 'Entry', mono: true },
  { key: 'seq', label: 'Sequence', mono: true },
  { key: 'inUse', label: 'In use' },
  { key: 'parentEntry', label: 'Parent entry', mono: true },
  { key: 'parentSeq', label: 'Parent sequence', mono: true },
  { key: 'parentPath', label: 'Parent path' },
  { key: 'name', label: 'File name' },
  { key: 'ext', label: 'Extension' },
  { key: 'size', label: 'File size', mono: true },
  { key: 'links', label: 'Link count (record header)', mono: true },
  { key: 'dir', label: 'Directory' },
  { key: 'hasAds', label: 'Has ADS' },
  { key: 'isAds', label: 'Is ADS' },
  { key: 'nameType', label: 'Name type' },
  { key: 'si0', label: T('SI created'), mono: true },
  { key: 'fn0', label: T('FN created'), mono: true },
  { key: 'si1', label: T('SI modified'), mono: true },
  { key: 'fn1', label: T('FN modified'), mono: true },
  { key: 'si2', label: T('SI record changed'), mono: true },
  { key: 'fn2', label: T('FN record changed'), mono: true },
  { key: 'si3', label: T('SI accessed'), mono: true },
  { key: 'fn3', label: T('FN accessed'), mono: true },
  { key: 'siFlags', label: 'SI flags' },
  { key: 'usn', label: 'Update sequence number', mono: true },
  { key: 'lsn', label: '$LogFile sequence number', mono: true },
  { key: 'secId', label: 'Security ID', mono: true },
  { key: 'objectId', label: 'Object ID', mono: true },
  { key: 'reparse', label: 'Reparse target' },
  { key: 'lus', label: 'Logged utility stream' },
  { key: 'zone', label: 'Zone.Identifier contents' },
  { key: 'pathNote', label: 'Path note' },
  { key: 'recFlags', label: 'Record flags' },
  { key: 'note', label: 'Record note' },
];

const REC_FLAGS: [number, string][] = [[1, 'InUse'], [2, 'Directory'], [4, 'Extension'], [8, 'IndexView']];

/** Bits kept per record in `misc`. */
const BAD_FIXUP = 1;
const BAAD = 2;
const EXTENSION = 4;
const NO_FN = 8;
const FREE_EXTENSION = 16;

export class MftTable implements LazyTable {
  readonly id = 'mft';
  readonly name = '$MFT';
  readonly description = 'One row per file name and per alternate data stream (ADS), like MFTECmd.';
  readonly columns = MFT_COLUMNS;
  readonly notes: string[] = [];
  /** Number of record slots in the file. */
  records = 0;
  recordSize = 1024;
  inUse = 0;
  empty = 0;
  extensions = 0;
  badFixups = 0;
  baad = 0;
  sha256 = '';

  // per record
  seq!: Uint16Array;
  flags!: Uint16Array;
  links!: Uint16Array;
  misc!: Uint8Array;
  lsn!: BigUint64Array;
  si!: BigUint64Array;
  siFlags!: Uint32Array;
  usn!: BigUint64Array;
  secId!: Uint32Array;
  dataSize!: Float64Array;
  adsCount!: Uint16Array;
  /** Row of the name used for paths (-1 when none). */
  pathRow!: Int32Array;
  objectId = new Map<number, string>();
  reparse = new Map<number, string>();
  lus = new Map<number, string>();
  /** Base record of each extension record. */
  baseOf = new Map<number, number>();
  /** Data sizes found in freed extension records, resolved once every base record is read. */
  private freeExtSize: { base: number; seq: number; size: number }[] = [];

  // per file name row
  fnRec = new Grow((n) => new Uint32Array(n), 1 << 16);
  fnParent = new Grow((n) => new Float64Array(n), 1 << 16);
  fnPseq = new Grow((n) => new Uint16Array(n), 1 << 16);
  fnNs = new Grow((n) => new Uint8Array(n), 1 << 16);
  fnTimes = new Grow((n) => new BigUint64Array(n), 1 << 18);
  fnName: string[] = [];
  /** Short DOS name folded into this row ('' when none). */
  fnDos: string[] = [];

  // per ADS row
  adsRec = new Grow((n) => new Uint32Array(n), 1 << 12);
  adsName: string[] = [];
  adsSize: number[] = [];
  adsText: string[] = [];

  /** Display order: >= 0 file name row, < 0 ADS row -(k + 1). */
  order!: Int32Array;
  private pathMemo = new Map<number, { path: string; note: string }>();

  get count() {
    return this.order?.length ?? 0;
  }

  static async open(file: EvidenceFile, progress?: (msg: string, f: number) => void | Promise<void>): Promise<MftTable> {
    const t = new MftTable();
    const head = await file.readRange(0, 4096);
    const alloc = head.length >= 0x20 ? head[0x1c] | (head[0x1d] << 8) | (head[0x1e] << 16) : 0;
    t.recordSize = alloc === 4096 ? 4096 : 1024;
    const n = Math.floor(file.size / t.recordSize);
    t.records = n;
    t.seq = new Uint16Array(n);
    t.flags = new Uint16Array(n);
    t.links = new Uint16Array(n);
    t.misc = new Uint8Array(n);
    t.lsn = new BigUint64Array(n);
    t.si = new BigUint64Array(n * 4);
    t.siFlags = new Uint32Array(n);
    t.usn = new BigUint64Array(n);
    t.secId = new Uint32Array(n);
    t.dataSize = new Float64Array(n).fill(NaN);
    t.adsCount = new Uint16Array(n);
    t.pathRow = new Int32Array(n).fill(-1);
    const adsRowsOf = new Map<number, number[]>();
    const hash = new Sha256();
    let index = 0;
    for (let off = 0; off < file.size; off += SLICE) {
      const chunk = await file.readRange(off, Math.min(SLICE, file.size - off));
      hash.update(chunk);
      for (let o = 0; o + t.recordSize <= chunk.length && index < n; o += t.recordSize, index++) {
        const raw = chunk.subarray(o, o + t.recordSize);
        if (raw[0] === 0 && raw[1] === 0 && raw[2] === 0 && raw[3] === 0) { t.empty++; continue; }
        const rec = parseFileRecord(raw);
        if (!rec) { t.empty++; continue; }
        t.addRecord(index, rec, adsRowsOf);
      }
      await progress?.(`Reading $MFT records… ${index.toLocaleString('en-US')} of ${n.toLocaleString('en-US')}`, Math.min(1, (off + SLICE) / file.size));
    }
    t.sha256 = hash.hex();
    t.finish(adsRowsOf);
    return t;
  }

  private addRecord(i: number, rec: FileRecord, adsRowsOf: Map<number, number[]>) {
    this.seq[i] = rec.seq;
    this.flags[i] = rec.flags;
    this.links[i] = rec.links;
    this.lsn[i] = rec.lsn;
    if (rec.flags & 1) this.inUse++;
    if (!rec.fixupOk) { this.misc[i] |= BAD_FIXUP; this.badFixups++; }
    if (rec.signature === 'BAAD') { this.misc[i] |= BAAD; this.baad++; }
    // Attributes in an extension record belong to its base record.
    // A freed extension record keeps its old base reference and stale
    // attributes: it is listed on its own row, never merged.
    let owner = i;
    if (rec.base.entry !== 0 && rec.base.entry < this.records && rec.base.entry !== i) {
      this.baseOf.set(i, rec.base.entry);
      if (rec.flags & 1) {
        owner = rec.base.entry;
        this.misc[i] |= EXTENSION;
        this.extensions++;
      } else {
        this.misc[i] |= FREE_EXTENSION;
        // Kept aside: if the base turns out to be a deleted file with the
        // same sequence, this is that file's own data size.
        if (rec.dataSize !== undefined) this.freeExtSize.push({ base: rec.base.entry, seq: rec.base.seq, size: rec.dataSize });
      }
    }
    if (owner === i && rec.si) {
      this.si[i * 4] = rec.si.created;
      this.si[i * 4 + 1] = rec.si.modified;
      this.si[i * 4 + 2] = rec.si.recordChanged;
      this.si[i * 4 + 3] = rec.si.accessed;
      this.siFlags[i] = rec.si.flags;
      this.usn[i] = rec.si.usn ?? 0n;
      this.secId[i] = rec.si.securityId ?? 0;
    }
    if (rec.dataSize !== undefined && Number.isNaN(this.dataSize[owner])) this.dataSize[owner] = rec.dataSize;
    if (rec.objectId) this.objectId.set(owner, rec.objectId);
    if (rec.reparseTarget) this.reparse.set(owner, rec.reparseTarget);
    if (rec.loggedStreams.length) this.lus.set(owner, [this.lus.get(owner), ...rec.loggedStreams].filter(Boolean).join(', '));
    for (const fn of rec.fns) {
      const row = this.fnName.length;
      this.fnRec.push(owner);
      this.fnParent.push(fn.parent.entry);
      this.fnPseq.push(fn.parent.seq);
      this.fnNs.push(fn.namespace);
      this.fnTimes.push(fn.created);
      this.fnTimes.push(fn.modified);
      this.fnTimes.push(fn.recordChanged);
      this.fnTimes.push(fn.accessed);
      this.fnName.push(fn.name);
      this.fnDos.push('');
      void row;
    }
    for (const a of rec.ads) {
      const k = this.adsName.length;
      this.adsRec.push(owner);
      this.adsName.push(a.name);
      this.adsSize.push(a.size);
      this.adsText.push(a.text ?? '');
      this.adsCount[owner]++;
      adsRowsOf.set(owner, [...(adsRowsOf.get(owner) ?? []), k]);
    }
  }

  /** Fold DOS names into their long name's row, pick path names, build the display order. */
  private finish(adsRowsOf: Map<number, number[]>) {
    // A deleted file frees its extension records with it. Windows bumps the
    // base record's sequence when it frees it, so accept seq or seq + 1.
    for (const x of this.freeExtSize) {
      if (this.flags[x.base] & 1) continue;
      if (this.seq[x.base] !== x.seq && this.seq[x.base] !== ((x.seq + 1) & 0xffff)) continue;
      if (Number.isNaN(this.dataSize[x.base])) this.dataSize[x.base] = x.size;
    }
    this.freeExtSize = [];
    // Group name rows by record with a counting sort (keeps file order inside a record).
    const total = this.fnName.length;
    const start = new Uint32Array(this.records + 1);
    for (let x = 0; x < total; x++) start[this.fnRec.get(x) + 1]++;
    for (let r = 0; r < this.records; r++) start[r + 1] += start[r];
    const fill = start.slice(0, this.records);
    const grouped = new Uint32Array(total);
    for (let x = 0; x < total; x++) grouped[fill[this.fnRec.get(x)]++] = x;
    const order: number[] = [];
    for (let r = 0; r < this.records; r++) {
      if (this.misc[r] & EXTENSION) continue;
      const rows = Array.from(grouped.subarray(start[r], start[r + 1]));
      const shown: number[] = [];
      const dos = rows.filter((x) => this.fnNs.get(x) === 2);
      for (const x of rows) {
        if (this.fnNs.get(x) === 2 && rows.length > 1 && rows.some((y) => this.fnNs.get(y) !== 2)) continue;
        shown.push(x);
      }
      // A short name belongs to the Windows-namespace name in the same folder.
      for (const d of dos) {
        const host = shown.find((x) => x !== d && this.fnNs.get(x) === 1 && this.fnParent.get(x) === this.fnParent.get(d));
        if (host !== undefined) this.fnDos[host] = this.fnName[d];
      }
      if (rows.length) {
        const names = rows.map((x) => ({ namespace: this.fnNs.get(x), x }));
        const pref = names.find((f) => f.namespace === 1 || f.namespace === 3) ?? names.find((f) => f.namespace === 0) ?? names[0];
        this.pathRow[r] = pref.x;
      }
      if (!rows.length) {
        if (!this.seq[r] && !this.flags[r] && !this.lsn[r]) continue;
        this.misc[r] |= NO_FN;
        // Keep records without a name so nothing is hidden: a row with no name.
        const row = this.fnName.length;
        this.fnRec.push(r);
        this.fnParent.push(NaN);
        this.fnPseq.push(0);
        this.fnNs.push(255);
        for (let k = 0; k < 4; k++) this.fnTimes.push(0n);
        this.fnName.push('');
        this.fnDos.push('');
        shown.push(row);
      }
      for (const x of shown) order.push(x);
      for (const k of adsRowsOf.get(r) ?? []) order.push(-(k + 1));
    }
    this.order = Int32Array.from(order);
    void preferredName;
  }

  /** Path of a directory entry, like MFTECmd's ".\Windows\System32". */
  dirPath(entry: number, depth = 0): { path: string; note: string } {
    if (entry === 5) return { path: '.', note: '' };
    const memo = this.pathMemo.get(entry);
    if (memo) return memo;
    let out: { path: string; note: string };
    if (depth > 255) out = { path: '', note: 'Folder chain too deep (loop?)' };
    else if (!(entry >= 0 && entry < this.records) || this.pathRow[entry] < 0) out = { path: '', note: `Parent entry ${entry} has no file name in this $MFT` };
    else {
      const row = this.pathRow[entry];
      const parent = this.fnParent.get(row);
      const pseq = this.fnPseq.get(row);
      const up = this.parentPath(parent, pseq, depth + 1);
      out = up.path ? { path: `${up.path}\\${this.fnName[row]}`, note: up.note } : { path: '', note: up.note };
    }
    if (this.pathMemo.size < 2_000_000) this.pathMemo.set(entry, out);
    return out;
  }

  /** Path of the folder a name points to, checking the stored sequence number. */
  parentPath(parent: number, pseq: number, depth = 0): { path: string; note: string } {
    if (!Number.isFinite(parent)) return { path: '', note: '' };
    if (parent === 5) return { path: '.', note: '' };
    if (parent >= this.records) return { path: '', note: `Parent entry ${parent} is past the end of this $MFT` };
    const cur = this.seq[parent];
    const inUse = (this.flags[parent] & 1) === 1;
    // A deleted folder's record has its sequence raised by one when it is freed.
    if (cur !== pseq && !(!inUse && cur === pseq + 1)) {
      return { path: '', note: `Parent entry ${parent} now has sequence ${cur}; this name points to sequence ${pseq}` };
    }
    return this.dirPath(parent, depth);
  }

  private fnTime(row: number, k: number): string {
    return filetimeToString(this.fnTimes.get(row * 4 + k));
  }

  cell(i: number, key: string): string {
    const o = this.order[i];
    const ads = o < 0 ? -(o + 1) : -1;
    const row = o >= 0 ? o : this.pathRow[this.adsRec.get(ads)];
    const r = o >= 0 ? this.fnRec.get(o) : this.adsRec.get(ads);
    const hasName = row >= 0 && this.fnNs.get(row) !== 255;
    switch (key) {
      case 'entry': return String(r);
      case 'seq': return String(this.seq[r]);
      case 'inUse': return this.flags[r] & 1 ? 'Yes' : 'No';
      case 'parentEntry': return hasName ? String(this.fnParent.get(row)) : '';
      case 'parentSeq': return hasName ? String(this.fnPseq.get(row)) : '';
      case 'parentPath': return hasName ? this.parentPath(this.fnParent.get(row), this.fnPseq.get(row)).path : '';
      case 'pathNote': return hasName ? this.parentPath(this.fnParent.get(row), this.fnPseq.get(row)).note : '';
      case 'name': {
        const base = hasName ? this.fnName[row] : '';
        return ads >= 0 ? `${base}:${this.adsName[ads]}` : base;
      }
      case 'ext': {
        if (ads >= 0 || !hasName) return '';
        if (this.flags[r] & 2) return '';
        const n = this.fnName[row];
        const d = n.lastIndexOf('.');
        return d > 0 ? n.slice(d) : '';
      }
      case 'size': {
        if (ads >= 0) return String(this.adsSize[ads]);
        const s = this.dataSize[r];
        return Number.isNaN(s) ? '' : String(s);
      }
      case 'links': return String(this.links[r]);
      case 'dir': return this.flags[r] & 2 ? 'Yes' : 'No';
      case 'hasAds': return this.adsCount[r] ? 'Yes' : 'No';
      case 'isAds': return ads >= 0 ? 'Yes' : 'No';
      case 'nameType': {
        if (!hasName || ads >= 0) return '';
        const ns = this.fnNs.get(row);
        const dos = this.fnDos[row];
        return (NAMESPACES[ns] ?? String(ns)) + (dos ? ` (DOS name ${dos})` : '');
      }
      case 'si0': case 'si1': case 'si2': case 'si3':
        return filetimeToString(this.si[r * 4 + Number(key[2])]);
      case 'fn0': case 'fn1': case 'fn2': case 'fn3':
        return hasName && ads < 0 ? this.fnTime(row, Number(key[2])) : '';
      case 'siFlags': return fileAttrNames(this.siFlags[r]);
      case 'usn': return this.usn[r] ? this.usn[r].toString() : '';
      case 'lsn': return this.lsn[r] ? this.lsn[r].toString() : '';
      case 'secId': return this.secId[r] ? String(this.secId[r]) : '';
      case 'objectId': return this.objectId.get(r) ?? '';
      case 'reparse': return this.reparse.get(r) ?? '';
      case 'lus': return this.lus.get(r) ?? '';
      case 'zone': return ads >= 0 ? this.adsText[ads] : '';
      case 'recFlags': return flagNames(this.flags[r], REC_FLAGS);
      case 'note': {
        const m = this.misc[r];
        const out: string[] = [];
        if (m & BAAD) out.push('Signature BAAD (Windows marked the record bad)');
        if (m & BAD_FIXUP) out.push('Update sequence check failed (torn or partial write)');
        if (m & NO_FN) out.push('No $FILE_NAME attribute');
        if (m & FREE_EXTENSION) out.push(`Extension record not in use (its base reference is entry ${this.baseOf.get(r)})`);
        return out.join('; ');
      }
    }
    return '';
  }

  readonly searchHint = 'Search names, paths, entry numbers. Enter';

  searchText(i: number): string {
    return `${this.cell(i, 'name')}\u0001${this.cell(i, 'parentPath')}\u0001${this.cell(i, 'entry')}`;
  }

  times(i: number): string[] {
    const out: string[] = [];
    for (const k of ['si0', 'si1', 'si2', 'si3', 'fn0', 'fn1', 'fn2', 'fn3']) {
      const v = this.cell(i, k);
      if (v) out.push(v);
    }
    return out;
  }

  sortKey(i: number, key: string): number | string | bigint | undefined {
    const o = this.order[i];
    const r = o >= 0 ? this.fnRec.get(o) : this.adsRec.get(-(o + 1));
    if (key === 'entry') return r;
    if (key === 'size') { const v = this.cell(i, 'size'); return v ? Number(v) : undefined; }
    if (key.startsWith('si') && key.length === 3) return this.si[r * 4 + Number(key[2])] || undefined;
    if (key.startsWith('fn') && key.length === 3) { const row = o >= 0 ? o : -1; return row >= 0 && this.fnNs.get(row) !== 255 ? this.fnTimes.get(row * 4 + Number(key[2])) || undefined : undefined; }
    if (key === 'usn') return this.usn[r] || undefined;
    if (key === 'lsn') return this.lsn[r] || undefined;
    return this.cell(i, key) || undefined;
  }

  // ---- lookups used by other NTFS views ----

  /** Name and full path of a record (for $J and $LogFile rows). */
  fullPath(entry: number, seq?: number): string {
    if (!(entry >= 0 && entry < this.records)) return '';
    if (seq !== undefined && this.seq[entry] !== seq && !((this.flags[entry] & 1) === 0 && this.seq[entry] === seq + 1)) return '';
    const p = entry === 5 ? { path: '.', note: '' } : this.dirPath(entry);
    return p.path;
  }

  /** Row indexes (display order) of one entry. */
  rowsOf(entry: number): number[] {
    const out: number[] = [];
    for (let i = 0; i < this.order.length; i++) {
      const o = this.order[i];
      const r = o >= 0 ? this.fnRec.get(o) : this.adsRec.get(-(o + 1));
      if (r === entry) out.push(i);
      else if (r > entry && out.length) break;
    }
    return out;
  }
}
