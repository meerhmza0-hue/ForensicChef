/**
 * Shell item lists (PIDLs) as stored in ComDlg32 MRUs, Taskband and similar.
 *
 * A list is a run of items, each starting with a 2-byte size that includes
 * itself, ending with a size of 0. Only the item kinds that matter for
 * reconstructing a path are decoded; anything else is shown by its type
 * byte so nothing is silently dropped.
 */
import { guidAt, latin1, utf16z } from '../../../core/bytes';
import { u16, u32 } from './util';

const ROOT_GUIDS: Record<string, string> = {
  '20D04FE0-3AEA-1069-A2D8-08002B30309D': 'This PC',
  '59031A47-3F72-44A7-89C5-5595FE6B30EE': 'User files',
  'F02C1A0D-BE21-4350-88B0-7367FC96EF3C': 'Network',
  '208D2C60-3AEA-1069-A2D7-08002B30309D': 'Network places',
  '450D8FBA-AD25-11D0-98A8-0800361B1103': 'Documents',
  '645FF040-5081-101B-9F08-00AA002F954E': 'Recycle Bin',
  '031E4825-7B94-4DC3-B131-E946B44C8DD5': 'Libraries',
  '679F85CB-0220-4080-B29B-5540CC05AAB6': 'Quick access',
  '26EE0668-A00A-44D7-9371-BEB064C98683': 'Control Panel',
  '21EC2020-3AEA-1069-A2DD-08002B30309D': 'Control Panel items',
  'B4BFCC3A-DB2C-424C-B029-7FE99A87C641': 'Desktop',
  '374DE290-123F-4565-9164-39C4925E467B': 'Downloads',
  'FDD39AD0-238F-46AF-ADB4-6C85480369C7': 'Documents',
  'D3162B92-9365-467A-956B-92703ACA08AF': 'Documents',
  '088E3905-0323-4B02-9826-5D99428E115F': 'Downloads',
  '24AD3AD4-A569-4530-98E1-AB02F9417AA8': 'Pictures',
  '3DFDF296-DBEC-4FB4-81D1-6A3438BCF4DE': 'Music',
  'F86FA3AB-70D2-4FC7-9C99-FCBF05467F3A': 'Videos',
  '0DB7E03F-FC29-4DC6-9020-FF41B59E513A': '3D Objects',
  'A8CDFF1C-4878-43BE-B5FD-F8091C1C60D0': 'Documents',
  '018D5C66-4533-4307-9B53-224DE2ED1FE6': 'OneDrive',
  'E31EA727-12ED-4702-820C-4B6445F92F1D': 'OneDrive',
  '9E3995AB-1F9C-4F13-B827-48B24B6C7174': 'User pinned',
  '5E591A74-DF96-48D3-8D67-1733BCEE28BA': 'Delegate folder',
};

export function knownFolder(guid: string): string {
  return ROOT_GUIDS[guid.replace(/[{}]/g, '').toUpperCase()] || `{${guid.replace(/[{}]/g, '')}}`;
}

/** The long name from a 0xBEEF0004 extension block inside an item, if any. */
function beef0004Name(item: Uint8Array): string {
  for (let i = 4; i + 8 <= item.length; i += 2) {
    if (u32(item, i) !== 0xbeef0004) continue;
    const start = i - 4; // block starts with size(2) version(2)
    const size = u16(item, start);
    const version = u16(item, start + 2);
    if (size < 0x14 || start + size > item.length) return '';
    let o = 0x12;
    if (version >= 7) o += 2 + 8 + 8;
    if (version >= 3) o += 2;
    if (version >= 9) o += 4;
    if (version >= 8) o += 4;
    if (start + o >= start + size) return '';
    return utf16z(item.subarray(start + o, start + size));
  }
  return '';
}

function asciiZ(b: Uint8Array): string {
  const z = b.indexOf(0);
  return latin1(z >= 0 ? b.subarray(0, z) : b);
}

/** Name for a file-entry item (type 0x30-0x3F), or an item laid out like one. */
function fileEntryName(item: Uint8Array, base = 0): string {
  const long = beef0004Name(item);
  if (long) return long;
  const type = item[base + 2];
  const nameAt = base + 14;
  if (nameAt >= item.length) return '';
  return type & 0x04 ? utf16z(item.subarray(nameAt)) : asciiZ(item.subarray(nameAt));
}

export interface ShellItem {
  type: number;
  name: string;
}

export function decodeItem(item: Uint8Array): ShellItem {
  const type = item.length > 2 ? item[2] : 0;
  const cls = type & 0x70;
  if (type === 0x1f && item.length >= 20) return { type, name: knownFolder(guidAt(item, 4)) };
  if (cls === 0x20) {
    const letter = asciiZ(item.subarray(3, Math.min(item.length, 23)));
    if (/^[A-Za-z]:\\?$/.test(letter)) return { type, name: letter.endsWith('\\') ? letter.slice(0, -1) : letter };
    if (item.length >= 20) return { type, name: knownFolder(guidAt(item, 4)) };
  }
  if (cls === 0x30) return { type, name: fileEntryName(item) };
  if (cls === 0x40) {
    const loc = asciiZ(item.subarray(5));
    return { type, name: loc };
  }
  if (type === 0x71 && item.length >= 30) return { type, name: knownFolder(guidAt(item, 14)) };
  if (type === 0x74 && latin1(item.subarray(4, 8)) === 'CFSF') {
    const inner = item.subarray(6);
    return { type, name: fileEntryName(item) || fileEntryName(inner) };
  }
  if (type === 0x61) {
    const s = beef0004Name(item) || utf16z(item.subarray(Math.min(item.length, 0x2c)));
    return { type, name: s };
  }
  const long = beef0004Name(item);
  return { type, name: long || `[shell item 0x${type.toString(16).padStart(2, '0')}]` };
}

/** Split a PIDL into items. Stops at the terminator or at a size that does not fit. */
export function splitItems(d: Uint8Array, start = 0): Uint8Array[] {
  const out: Uint8Array[] = [];
  let o = start;
  while (o + 2 <= d.length) {
    const size = u16(d, o);
    if (size === 0) break;
    if (size < 3 || o + size > d.length) break;
    out.push(d.subarray(o, o + size));
    o += size;
  }
  return out;
}

/** A readable path for a PIDL: "C:\Users\x\file.txt", "Desktop\notes.txt", "\\server\share\dir". */
export function pidlPath(d: Uint8Array, start = 0): string {
  const parts = splitItems(d, start).map(decodeItem);
  const names: string[] = [];
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i];
    if (p.name === 'This PC' && i + 1 < parts.length) continue; // "This PC\C:" reads as "C:"
    if ((p.name === 'Network' || p.name === 'Network places') && i + 1 < parts.length && parts[i + 1].name.startsWith('\\\\')) continue;
    if (p.name) names.push(p.name);
  }
  return names.join('\\').replace(/^([A-Za-z]:)\\\\/, '$1\\');
}
