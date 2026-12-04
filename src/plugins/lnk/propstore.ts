/**
 * Serialized property stores (MS-PROPSTORE), as found in LNK
 * PropertyStoreDataBlocks, jump list DestList entries and the
 * DestListPropertyStore stream. Read-only; every value is shown as stored.
 *
 * Property names are only given for keys listed in Microsoft's propkey.h
 * that we are sure of. Every other property shows its format ID and number.
 */
import { ByteReader, guidAt, hex, latin1, utf16z } from '../../core/bytes';
import { filetimeToString } from '../../core/time';

/** Format ID whose properties are named by strings instead of numbers. */
const STRING_NAMED = '{D5CDD505-2E9C-101B-9397-08002B2CF9AE}';

/** Canonical names from propkey.h ("{fmtid}/id"). */
const NAMES: Record<string, string> = {
  '{B725F130-47EF-101A-A5F1-02608C9EEBAC}/2': 'System.ItemFolderNameDisplay',
  '{B725F130-47EF-101A-A5F1-02608C9EEBAC}/4': 'System.ItemTypeText',
  '{B725F130-47EF-101A-A5F1-02608C9EEBAC}/10': 'System.ItemNameDisplay',
  '{B725F130-47EF-101A-A5F1-02608C9EEBAC}/12': 'System.Size',
  '{B725F130-47EF-101A-A5F1-02608C9EEBAC}/13': 'System.FileAttributes',
  '{B725F130-47EF-101A-A5F1-02608C9EEBAC}/14': 'System.DateModified',
  '{B725F130-47EF-101A-A5F1-02608C9EEBAC}/15': 'System.DateCreated',
  '{B725F130-47EF-101A-A5F1-02608C9EEBAC}/16': 'System.DateAccessed',
  '{28636AA6-953D-11D2-B5D6-00C04FD918D0}/30': 'System.ParsingPath',
  '{B9B4B3FC-2B51-4A42-B5D8-324146AFCF25}/2': 'System.Link.TargetParsingPath',
  '{9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3}/5': 'System.AppUserModel.ID',
  '{446D16B1-8DAD-4870-A748-402EA43D788C}/100': 'System.ThumbnailCacheId',
  '{446D16B1-8DAD-4870-A748-402EA43D788C}/104': 'System.VolumeId',
  '{41CF5AE0-F75A-4806-BD87-59C7D9248EB9}/100': 'System.FileName',
  '{E3E0584C-B788-4A5A-BB20-7F5A44C9ACDD}/6': 'System.ItemFolderPathDisplay',
  '{E3E0584C-B788-4A5A-BB20-7F5A44C9ACDD}/7': 'System.ItemPathDisplay',
  '{F29F85E0-4FF9-1068-AB91-08002B27B3D9}/2': 'System.Title',
  '{F29F85E0-4FF9-1068-AB91-08002B27B3D9}/4': 'System.Author',
};

export interface PropValue {
  /** Format ID of the storage. */
  fmtid: string;
  /** Property number, or the string name for string-named storages. */
  id: string;
  /** Canonical name when known, else ''. */
  name: string;
  /** Variant type, e.g. "VT_LPWSTR (0x001F)". */
  vtype: string;
  /** The value as text, unchanged. FILETIMEs are written as stored (UTC). */
  value: string;
  /** true when the value is a VT_FILETIME (stored as UTC). */
  utc?: boolean;
}

export interface PropStore {
  props: PropValue[];
  warnings: string[];
}

const VT: Record<number, string> = {
  0x00: 'VT_EMPTY', 0x01: 'VT_NULL', 0x02: 'VT_I2', 0x03: 'VT_I4', 0x04: 'VT_R4', 0x05: 'VT_R8', 0x06: 'VT_CY',
  0x07: 'VT_DATE', 0x08: 'VT_BSTR', 0x0a: 'VT_ERROR', 0x0b: 'VT_BOOL', 0x10: 'VT_I1', 0x11: 'VT_UI1', 0x12: 'VT_UI2',
  0x13: 'VT_UI4', 0x14: 'VT_I8', 0x15: 'VT_UI8', 0x16: 'VT_INT', 0x17: 'VT_UINT', 0x1e: 'VT_LPSTR', 0x1f: 'VT_LPWSTR',
  0x40: 'VT_FILETIME', 0x41: 'VT_BLOB', 0x42: 'VT_STREAM', 0x43: 'VT_STORAGE', 0x44: 'VT_STREAMED_OBJECT',
  0x45: 'VT_STORED_OBJECT', 0x46: 'VT_BLOB_OBJECT', 0x47: 'VT_CF', 0x48: 'VT_CLSID',
};

function vtName(t: number): string {
  const base = VT[t & 0x0fff] ?? 'VT_?';
  const pre = t & 0x1000 ? 'VT_VECTOR|' : t & 0x2000 ? 'VT_ARRAY|' : '';
  return `${pre}${base} (0x${t.toString(16).toUpperCase().padStart(4, '0')})`;
}

/** Decode one scalar of type `t` at `o`; returns text and bytes used. */
function scalar(r: ByteReader, o: number, end: number, t: number): { text: string; used: number; utc?: boolean } | undefined {
  const need = (n: number) => o + n <= end;
  switch (t) {
    case 0x00: case 0x01: return { text: '', used: 0 };
    case 0x02: return need(2) ? { text: String((r.u16(o) << 16) >> 16), used: 2 } : undefined;
    case 0x12: return need(2) ? { text: String(r.u16(o)), used: 2 } : undefined;
    case 0x0b: return need(2) ? { text: r.u16(o) ? 'True' : 'False', used: 2 } : undefined;
    case 0x10: return need(1) ? { text: String((r.u8(o) << 24) >> 24), used: 1 } : undefined;
    case 0x11: return need(1) ? { text: String(r.u8(o)), used: 1 } : undefined;
    case 0x03: case 0x16: case 0x0a: return need(4) ? { text: String(r.i32(o)), used: 4 } : undefined;
    case 0x13: case 0x17: return need(4) ? { text: String(r.u32(o)), used: 4 } : undefined;
    case 0x04: return need(4) ? { text: String(new DataView(r.bytes.buffer, r.bytes.byteOffset + o, 4).getFloat32(0, true)), used: 4 } : undefined;
    case 0x05: case 0x07: return need(8) ? { text: String(new DataView(r.bytes.buffer, r.bytes.byteOffset + o, 8).getFloat64(0, true)), used: 8 } : undefined;
    case 0x14: return need(8) ? { text: String(new DataView(r.bytes.buffer, r.bytes.byteOffset + o, 8).getBigInt64(0, true)), used: 8 } : undefined;
    case 0x15: case 0x06: return need(8) ? { text: String(r.u64(o)), used: 8 } : undefined;
    case 0x40: return need(8) ? { text: filetimeToString(r.u64(o)), used: 8, utc: true } : undefined;
    case 0x48: return need(16) ? { text: guidAt(r.bytes, o), used: 16 } : undefined;
    case 0x1f: {
      if (!need(4)) return undefined;
      const n = r.u32(o);
      const bytes = n * 2;
      if (o + 4 + bytes > end) return undefined;
      const used = 4 + bytes + ((4 - (bytes % 4)) % 4);
      return { text: utf16z(r.slice(o + 4, bytes)), used: Math.min(used, end - o) };
    }
    case 0x08: case 0x1e: {
      if (!need(4)) return undefined;
      const n = r.u32(o);
      if (o + 4 + n > end) return undefined;
      const raw = r.slice(o + 4, n);
      const z = raw.indexOf(0);
      const used = 4 + n + ((4 - (n % 4)) % 4);
      return { text: latin1(z >= 0 ? raw.subarray(0, z) : raw), used: Math.min(used, end - o) };
    }
    case 0x41: case 0x46: {
      if (!need(4)) return undefined;
      const n = r.u32(o);
      if (o + 4 + n > end) return undefined;
      return { text: `${n} bytes: ${hex(r.slice(o + 4, n), 64)}`, used: 4 + n };
    }
    default: return undefined;
  }
}

function typedValue(r: ByteReader, o: number, end: number): { vtype: string; value: string; utc?: boolean } {
  if (o + 4 > end) return { vtype: '', value: '' };
  const t = r.u16(o);
  const base = t & 0x0fff;
  const raw = () => hex(r.slice(o + 4, end - o - 4), 64);
  if (t & 0x1000) {
    if (o + 8 > end) return { vtype: vtName(t), value: raw() };
    const n = r.u32(o + 4);
    const parts: string[] = [];
    let p = o + 8;
    for (let i = 0; i < n && i < 1000; i++) {
      const s = scalar(r, p, end, base);
      if (!s) return { vtype: vtName(t), value: `${parts.join('; ')} [could not read item ${i + 1}: ${raw()}]` };
      parts.push(s.text);
      p += s.used;
    }
    return { vtype: vtName(t), value: parts.join('; '), utc: base === 0x40 || undefined };
  }
  const s = scalar(r, o + 4, end, base);
  if (!s) return { vtype: vtName(t), value: `raw: ${raw()}` };
  return { vtype: vtName(t), value: s.text, utc: s.utc };
}

/**
 * Parse a run of serialized property storages starting at `start`. Stops at
 * a storage size of 0 or at `end`.
 */
export function parsePropStore(bytes: Uint8Array, start = 0, end = bytes.length): PropStore {
  const r = new ByteReader(bytes);
  const props: PropValue[] = [];
  const warnings: string[] = [];
  let o = start;
  end = Math.min(end, bytes.length);
  while (o + 4 <= end) {
    const size = r.u32(o);
    if (size === 0) break;
    if (size < 24 || o + size > end) { warnings.push(`Property storage at offset ${o} has a size (${size}) that does not fit`); break; }
    if (r.ascii(o + 4, 4) !== '1SPS') { warnings.push(`Property storage at offset ${o} has no 1SPS signature`); break; }
    const fmtid = guidAt(bytes, o + 8);
    const sEnd = o + size;
    let p = o + 24;
    while (p + 4 <= sEnd) {
      const vsize = r.u32(p);
      if (vsize === 0) break;
      if (vsize < 9 || p + vsize > sEnd) { warnings.push(`Property value at offset ${p} has a size (${vsize}) that does not fit`); break; }
      const vEnd = p + vsize;
      let id: string;
      let valAt: number;
      if (fmtid === STRING_NAMED) {
        const nameSize = r.u32(p + 4);
        id = utf16z(r.slice(p + 9, nameSize));
        valAt = p + 9 + nameSize;
      } else {
        id = String(r.u32(p + 4));
        valAt = p + 9;
      }
      const tv = typedValue(r, valAt, vEnd);
      props.push({ fmtid, id, name: fmtid === STRING_NAMED ? id : NAMES[`${fmtid}/${id}`] ?? '', ...tv });
      p = vEnd;
    }
    o = sEnd;
  }
  return { props, warnings };
}
