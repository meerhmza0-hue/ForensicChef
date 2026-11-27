/** Decode registry value data for display. Pure functions, read-only. */
import { hex, utf16 } from '../../core/bytes';
import { filetimeFromBytes, filetimeToString } from '../../core/time';

export const REG_TYPES: Record<number, string> = {
  0: 'REG_NONE',
  1: 'REG_SZ',
  2: 'REG_EXPAND_SZ',
  3: 'REG_BINARY',
  4: 'REG_DWORD',
  5: 'REG_DWORD_BIG_ENDIAN',
  6: 'REG_LINK',
  7: 'REG_MULTI_SZ',
  8: 'REG_RESOURCE_LIST',
  9: 'REG_FULL_RESOURCE_DESCRIPTOR',
  10: 'REG_RESOURCE_REQUIREMENTS_LIST',
  11: 'REG_QWORD',
};

/** Device property types stored as 0xFFFF0000 | DEVPROP_TYPE. */
const DEVPROP_TYPES: Record<number, string> = {
  0x02: 'DEVPROP_TYPE_SBYTE',
  0x03: 'DEVPROP_TYPE_BYTE',
  0x04: 'DEVPROP_TYPE_INT16',
  0x05: 'DEVPROP_TYPE_UINT16',
  0x06: 'DEVPROP_TYPE_INT32',
  0x07: 'DEVPROP_TYPE_UINT32',
  0x08: 'DEVPROP_TYPE_INT64',
  0x09: 'DEVPROP_TYPE_UINT64',
  0x0d: 'DEVPROP_TYPE_GUID',
  0x10: 'DEVPROP_TYPE_FILETIME',
  0x11: 'DEVPROP_TYPE_BOOLEAN',
  0x12: 'DEVPROP_TYPE_STRING',
  0x2012: 'DEVPROP_TYPE_STRING_LIST',
  0x1003: 'DEVPROP_TYPE_BINARY',
};

export function typeName(type: number): string {
  if (REG_TYPES[type]) return REG_TYPES[type];
  if ((type & 0xffff0000) >>> 0 === 0xffff0000) {
    const d = DEVPROP_TYPES[type & 0xffff];
    return d ? `${d} (0x${(type >>> 0).toString(16).toUpperCase()})` : `0x${(type >>> 0).toString(16).toUpperCase()}`;
  }
  return `0x${(type >>> 0).toString(16).toUpperCase().padStart(8, '0')}`;
}

/** UTF-16LE string with trailing NULs removed. */
export function regString(b: Uint8Array): string {
  return utf16(b).replace(/\u0000+$/, '');
}

export function regMultiString(b: Uint8Array): string[] {
  const s = utf16(b);
  const parts = s.split('\u0000');
  // Trailing empty strings come from the double-NUL terminator.
  while (parts.length && parts[parts.length - 1] === '') parts.pop();
  return parts;
}

function dv(b: Uint8Array) {
  return new DataView(b.buffer, b.byteOffset, b.byteLength);
}

export interface Decoded {
  /** Short form for the table. */
  display: string;
  /** Full form for the details pane. */
  full: string;
}

export function decodeValue(type: number, b: Uint8Array): Decoded {
  const devType = (type & 0xffff0000) >>> 0 === 0xffff0000 ? type & 0xffff : -1;
  switch (type) {
    case 1:
    case 2:
    case 6: {
      const s = regString(b);
      return { display: s, full: s };
    }
    case 7: {
      const parts = regMultiString(b);
      return { display: parts.join(' | '), full: parts.join('\n') };
    }
    case 4:
      if (b.length >= 4) {
        const n = dv(b).getUint32(0, true);
        return { display: `0x${n.toString(16).toUpperCase().padStart(8, '0')} (${n})`, full: `${n}` };
      }
      break;
    case 5:
      if (b.length >= 4) {
        const n = dv(b).getUint32(0, false);
        return { display: `0x${n.toString(16).toUpperCase().padStart(8, '0')} (${n})`, full: `${n}` };
      }
      break;
    case 11:
      if (b.length >= 8) {
        const n = dv(b).getBigUint64(0, true);
        return { display: `0x${n.toString(16).toUpperCase().padStart(16, '0')} (${n})`, full: `${n}` };
      }
      break;
  }
  if (devType === 0x10 && b.length >= 8) {
    const t = filetimeToString(filetimeFromBytes(b));
    return { display: t || '(zero)', full: t };
  }
  if (devType === 0x12) {
    const s = regString(b);
    return { display: s, full: s };
  }
  if (devType === 0x2012) {
    const parts = regMultiString(b);
    return { display: parts.join(' | '), full: parts.join('\n') };
  }
  if (devType === 0x07 && b.length >= 4) {
    const n = dv(b).getUint32(0, true);
    return { display: `${n}`, full: `${n}` };
  }
  return { display: hex(b, 48), full: hex(b) };
}
