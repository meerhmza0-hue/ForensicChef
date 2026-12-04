/**
 * Jump lists: AutomaticDestinations (an OLE compound file holding a
 * DestList stream and one LNK stream per entry) and CustomDestinations
 * (a flat file of categories holding LNKs). Read-only.
 *
 * DestList versions 1 to 4 follow libyal's "Jump lists format". Version 6
 * (Windows 11) is undocumented; its layout was worked out from john's sample
 * (86 files, every entry walk ends exactly on the stream's end, 1,849 of
 * 1,849 entries match an LNK stream): the version 2-4 entry, then a 4-byte
 * size and that many bytes of trailing data (a serialized property store)
 * after the path. Fields nobody has identified are shown raw as "Unknown".
 */
import { ByteReader, guidAt, hex, latin1, utf16 } from '../../core/bytes';
import { filetimeToString } from '../../core/time';
import { parseCfb } from './cfb';
import { isLnk, parseLnk, uuidV1, type LnkParsed } from './lnk';
import { parsePropStore, type PropValue } from './propstore';

export interface DestHeader {
  version: number;
  entries: number;
  pinned: number;
  /** Unknown 32-bit float at offset 12, shown raw. */
  unknownFloat: number;
  lastEntryNumber: number;
  lastRevision: number;
}

export interface DestEntry {
  /** Offset of the entry inside the DestList stream. */
  offset: number;
  checksum: string;
  volumeDroid: string;
  fileDroid: string;
  birthVolumeDroid: string;
  birthFileDroid: string;
  fileDroidTime: string;
  fileDroidMac: string;
  hostName: string;
  entryNumber: number;
  /** Stream name of the LNK this entry describes (entry number in lower-case hex). */
  streamName: string;
  unknown92: number;
  unknownFloat96: number;
  lastUsed: string;
  /** -1 means not pinned; 0 or more is the pin position. */
  pinStatus: number;
  unknown112?: number;
  accessCount?: number;
  unknown120?: string;
  path: string;
  /** Version 6: trailing property store after the path. */
  props: PropValue[];
  trailingSize: number;
}

export interface AutoJumpList {
  cfbWarnings: string[];
  header?: DestHeader;
  entries: DestEntry[];
  /** Every stream in the compound file with its size. */
  streams: { name: string; size: number }[];
  /** LNKs by stream name. */
  lnks: Map<string, { bytes: Uint8Array; lnk?: LnkParsed; error?: string }>;
  /** Stream names that hold an LNK but have no DestList entry. */
  orphanStreams: string[];
  /** DestList entries whose stream is missing. */
  missingStreams: number[];
  storeProps: PropValue[];
  warnings: string[];
  /** '' when the file holds data, else why it is empty. */
  empty: string;
}

function f32(r: ByteReader, o: number): number {
  return new DataView(r.bytes.buffer, r.bytes.byteOffset + o, 4).getFloat32(0, true);
}

export function parseDestList(bytes: Uint8Array): { header: DestHeader; entries: DestEntry[]; warnings: string[] } {
  if (bytes.length < 32) throw new Error(`DestList is ${bytes.length} bytes, too short for its header`);
  const r = new ByteReader(bytes);
  const header: DestHeader = {
    version: r.u32(0), entries: r.u32(4), pinned: r.u32(8), unknownFloat: f32(r, 12),
    lastEntryNumber: r.u32(16), lastRevision: r.u32(24),
  };
  const v = header.version;
  const warnings: string[] = [];
  if (![1, 2, 3, 4, 6].includes(v)) warnings.push(`DestList version ${v} has not been seen before; read with the version ${v < 2 ? 1 : '2 and later'} layout`);
  const entries: DestEntry[] = [];
  const fixed = v >= 2 ? 130 : 114;
  let o = 32;
  while (o < bytes.length) {
    if (o + fixed > bytes.length) { warnings.push(`DestList entry at offset ${o} is cut short (${bytes.length - o} bytes left)`); break; }
    const pathChars = r.u16(o + fixed - 2);
    const pathEnd = o + fixed + pathChars * 2;
    if (pathEnd > bytes.length) { warnings.push(`DestList entry at offset ${o}: path of ${pathChars} characters runs past the end`); break; }
    const fd = uuidV1(bytes, o + 24);
    const e: DestEntry = {
      offset: o,
      checksum: hex(r.slice(o, 8)).replace(/ /g, ''),
      volumeDroid: guidAt(bytes, o + 8), fileDroid: guidAt(bytes, o + 24),
      birthVolumeDroid: guidAt(bytes, o + 40), birthFileDroid: guidAt(bytes, o + 56),
      fileDroidTime: fd.time, fileDroidMac: fd.mac,
      hostName: (() => { const b = r.slice(o + 72, 16); const z = b.indexOf(0); return latin1(z >= 0 ? b.subarray(0, z) : b); })(),
      entryNumber: r.u32(o + 88),
      streamName: r.u32(o + 88).toString(16),
      unknown92: r.u32(o + 92),
      unknownFloat96: f32(r, o + 96),
      lastUsed: filetimeToString(r.u64(o + 100)),
      pinStatus: r.i32(o + 108),
      path: utf16(r.slice(o + fixed, pathChars * 2)),
      props: [], trailingSize: 0,
    };
    if (v >= 2) {
      e.unknown112 = r.u32(o + 112);
      e.accessCount = r.u32(o + 116);
      e.unknown120 = hex(r.slice(o + 120, 8)).replace(/ /g, '');
    }
    let next = pathEnd;
    if (v >= 2) {
      if (pathEnd + 4 > bytes.length) { warnings.push(`DestList entry at offset ${o}: the 4 bytes after the path are missing`); entries.push(e); break; }
      if (v >= 5) {
        const t = r.u32(pathEnd);
        if (pathEnd + 4 + t > bytes.length) { warnings.push(`DestList entry at offset ${o}: trailing data of ${t} bytes runs past the end`); entries.push(e); break; }
        e.trailingSize = t;
        if (t) {
          const ps = parsePropStore(bytes, pathEnd + 4, pathEnd + 4 + t);
          e.props = ps.props;
          warnings.push(...ps.warnings.map((w) => `Entry ${e.entryNumber}: ${w}`));
        }
        next = pathEnd + 4 + t;
      } else next = pathEnd + 4;
    }
    entries.push(e);
    o = next;
  }
  if (entries.length !== header.entries) warnings.push(`Header says ${header.entries} entries, ${entries.length} were read`);
  return { header, entries, warnings };
}

export function parseAutomatic(bytes: Uint8Array): AutoJumpList {
  const out: AutoJumpList = { cfbWarnings: [], entries: [], streams: [], lnks: new Map(), orphanStreams: [], missingStreams: [], storeProps: [], warnings: [], empty: '' };
  if (bytes.length === 0) { out.empty = 'Empty (0 bytes)'; return out; }
  const cfb = parseCfb(bytes);
  out.cfbWarnings = cfb.warnings;
  for (const [name, e] of cfb.streams) out.streams.push({ name, size: e.size });
  out.streams.sort((a, b) => a.name.localeCompare(b.name, 'en', { numeric: true }));
  const dl = cfb.streams.get('DestList');
  if (!dl) out.empty = cfb.streams.size ? 'No DestList stream' : 'Empty jump list (no streams)';
  else if (dl.size === 0) out.empty = 'Empty jump list (DestList is 0 bytes)';
  else {
    try {
      const d = parseDestList(cfb.read(dl));
      out.header = d.header;
      out.entries = d.entries;
      out.warnings.push(...d.warnings);
    } catch (err) {
      out.warnings.push(err instanceof Error ? err.message : String(err));
    }
  }
  const store = cfb.streams.get('DestListPropertyStore');
  if (store && store.size > 4) {
    const b = cfb.read(store);
    const ps = parsePropStore(b, 4);
    out.storeProps = ps.props;
    out.warnings.push(...ps.warnings.map((w) => `DestListPropertyStore: ${w}`));
  }
  for (const [name, e] of cfb.streams) {
    if (name === 'DestList' || name === 'DestListPropertyStore') continue;
    const b = cfb.read(e);
    let lnk: LnkParsed | undefined;
    let error: string | undefined;
    try { lnk = parseLnk(b); } catch (err) { error = err instanceof Error ? err.message : String(err); }
    out.lnks.set(name, { bytes: b, lnk, error });
  }
  const used = new Set(out.entries.map((e) => e.streamName));
  out.orphanStreams = [...out.lnks.keys()].filter((n) => !used.has(n)).sort();
  out.missingStreams = out.entries.filter((e) => !out.lnks.has(e.streamName)).map((e) => e.entryNumber);
  return out;
}

// ---------- CustomDestinations ----------

const LNK_CLSID = '{00021401-0000-0000-C000-000000000046}';
const FOOTER = 0xbabffbab;

export interface CustomEntry {
  category: string;
  categoryType: number;
  index: number;
  offset: number;
  bytes: Uint8Array;
  lnk?: LnkParsed;
  error?: string;
}

export interface CustomJumpList {
  version: number;
  categories: { type: number; label: string; entries: number }[];
  entries: CustomEntry[];
  warnings: string[];
  empty: string;
}

const KNOWN_CATEGORY: Record<number, string> = { 1: 'Frequent', 2: 'Recent' };

export function parseCustom(bytes: Uint8Array): CustomJumpList {
  const out: CustomJumpList = { version: 0, categories: [], entries: [], warnings: [], empty: '' };
  if (bytes.length === 0) { out.empty = 'Empty (0 bytes)'; return out; }
  if (bytes.every((x) => x === 0)) { out.empty = 'Every byte is zero, no data'; return out; }
  if (bytes.length < 12) throw new Error(`Too short for a CustomDestinations header (${bytes.length} bytes)`);
  const r = new ByteReader(bytes);
  out.version = r.u32(0);
  if (out.version !== 2) throw new Error(`Not a CustomDestinations file (version ${out.version}, expected 2; starts with "${latin1(r.slice(0, 8)).replace(/[^\x20-\x7e]/g, '.')}")`);
  const nCat = r.u32(4);
  let o = 12;
  for (let c = 0; c < nCat; c++) {
    if (o + 4 > bytes.length) { out.warnings.push(`Category ${c + 1} of ${nCat} is past the end of the file`); break; }
    const type = r.u32(o);
    o += 4;
    let label = '';
    let count = 0;
    if (type === 0) {
      const n = r.u16(o);
      label = utf16(r.slice(o + 2, n * 2));
      o += 2 + n * 2;
      count = r.u32(o);
      o += 4;
    } else if (type === 1) {
      const id = r.i32(o);
      label = `Known category: ${KNOWN_CATEGORY[id] ?? `id ${id}`}`;
      o += 4;
    } else if (type === 2) {
      label = 'Tasks';
      count = r.u32(o);
      o += 4;
    } else {
      out.warnings.push(`Category ${c + 1} has unknown type ${type} at offset ${o - 4}; stopped reading`);
      break;
    }
    if (type === 0) label = `Custom: ${label}`;
    let read = 0;
    for (let i = 0; i < count; i++) {
      if (o + 16 > bytes.length) { out.warnings.push(`${label}: entry ${i + 1} is past the end`); break; }
      const clsid = guidAt(bytes, o);
      if (clsid !== LNK_CLSID) { out.warnings.push(`${label}: entry ${i + 1} at offset ${o} has class ID ${clsid}, not a shortcut; stopped reading this category`); break; }
      const start = o + 16;
      const rest = bytes.subarray(start);
      const entry: CustomEntry = { category: label, categoryType: type, index: i, offset: start, bytes: rest };
      if (!isLnk(rest)) { entry.error = 'No shortcut header after the class ID'; out.entries.push(entry); break; }
      try {
        entry.lnk = parseLnk(rest);
        entry.bytes = rest.subarray(0, entry.lnk.length);
        o = start + entry.lnk.length;
      } catch (err) {
        entry.error = err instanceof Error ? err.message : String(err);
        out.entries.push(entry);
        break;
      }
      out.entries.push(entry);
      read++;
    }
    out.categories.push({ type, label, entries: read });
    if (o + 4 <= bytes.length && r.u32(o) === FOOTER) o += 4;
    else out.warnings.push(`${label}: footer signature 0xBABFFBAB not found at offset ${o}`);
  }
  if (o < bytes.length) out.warnings.push(`${bytes.length - o} bytes after the last category were not read`);
  return out;
}

