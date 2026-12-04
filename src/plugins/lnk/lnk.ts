/**
 * Windows shortcut (.lnk) parser, written from Microsoft's MS-SHLLINK
 * specification. Used for loose .lnk files and for the LNKs embedded in
 * jump lists. Read-only: the input bytes are never changed.
 *
 * Time zones (john, 2026-12-04): header target times and property store
 * FILETIMEs are stored by Windows as UTC; the tracker time is decoded from
 * the version 1 UUID (UTC by the UUID standard); shell item FAT dates have
 * no time zone.
 */
import { ByteReader, guidAt, hex, utf16, utf16z } from '../../core/bytes';
import { filetimeToString } from '../../core/time';
import { parsePropStore, type PropValue } from './propstore';
import { idListPath, parseIdList, type ShellItem } from './shellitems';

export const LNK_HEADER = [0x4c, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];

export function isLnk(b: Uint8Array): boolean {
  return b.length >= 20 && LNK_HEADER.every((x, i) => b[i] === x);
}

const FLAG_NAMES = [
  'HasLinkTargetIDList', 'HasLinkInfo', 'HasName', 'HasRelativePath', 'HasWorkingDir', 'HasArguments', 'HasIconLocation',
  'IsUnicode', 'ForceNoLinkInfo', 'HasExpString', 'RunInSeparateProcess', 'Unused1', 'HasDarwinID', 'RunAsUser', 'HasExpIcon',
  'NoPidlAlias', 'Unused2', 'RunWithShimLayer', 'ForceNoLinkTrack', 'EnableTargetMetadata', 'DisableLinkPathTracking',
  'DisableKnownFolderTracking', 'DisableKnownFolderAlias', 'AllowLinkToLink', 'UnaliasOnSave', 'PreferEnvironmentPath',
  'KeepLocalIDListForUNCTarget',
];

const DRIVE_TYPES = ['Unknown', 'No root directory', 'Removable', 'Fixed', 'Remote (network)', 'CD-ROM', 'RAM disk'];
const SHOW = new Map([[1, 'Normal'], [3, 'Maximized'], [7, 'Minimized (no activate)']]);

export interface Tracker {
  machineId: string;
  volumeDroid: string;
  fileDroid: string;
  birthVolumeDroid: string;
  birthFileDroid: string;
  /** Decoded from the file droid when it is a version 1 UUID. */
  fileDroidTime: string;
  fileDroidMac: string;
  birthFileDroidTime: string;
  birthFileDroidMac: string;
}

export interface ExtraBlock {
  signature: number;
  name: string;
  offset: number;
  size: number;
  fields: [string, string][];
}

export interface LinkInfo {
  flags: number;
  driveType: string;
  driveSerial: string;
  volumeLabel: string;
  localBasePath: string;
  netName: string;
  deviceName: string;
  netProviderType: string;
  commonPathSuffix: string;
}

export interface LnkParsed {
  flags: number;
  flagNames: string[];
  attributes: number;
  created: string;
  accessed: string;
  modified: string;
  fileSize: number;
  iconIndex: number;
  showCommand: string;
  hotKey: string;
  idList: ShellItem[];
  idListPath: string;
  linkInfo?: LinkInfo;
  name: string;
  relativePath: string;
  workingDir: string;
  arguments: string;
  iconLocation: string;
  extra: ExtraBlock[];
  tracker?: Tracker;
  props: PropValue[];
  knownFolder: string;
  envPath: string;
  /** Best available path to the target. */
  targetPath: string;
  warnings: string[];
  /** Bytes the structures account for (an embedded LNK may be followed by other data). */
  length: number;
}

const UUID_TO_FILETIME = 0x01b21dd213814000n - 116444736000000000n; // 1582-10-15 to 1601-01-01, in 100 ns

/** Time (as a FILETIME string, UTC) and MAC from a version 1 UUID; empty for other versions. */
export function uuidV1(b: Uint8Array, o: number): { time: string; mac: string } {
  if (b.length < o + 16) return { time: '', mac: '' };
  const r = new ByteReader(b);
  const low = BigInt(r.u32(o));
  const mid = BigInt(r.u16(o + 4));
  const hiv = r.u16(o + 6);
  if (hiv >> 12 !== 1) return { time: '', mac: '' };
  const ts = (BigInt(hiv & 0x0fff) << 48n) | (mid << 32n) | low;
  const ft = ts - UUID_TO_FILETIME;
  const mac = Array.from(b.subarray(o + 10, o + 16), (x) => x.toString(16).padStart(2, '0')).join(':');
  return { time: ft > 0n ? filetimeToString(ft) : '', mac };
}

function hotKeyText(v: number): string {
  if (!v) return '';
  const low = v & 0xff;
  const high = v >> 8;
  let key = '';
  if (low >= 0x30 && low <= 0x5a) key = String.fromCharCode(low);
  else if (low >= 0x70 && low <= 0x87) key = `F${low - 0x6f}`;
  else if (low === 0x90) key = 'NUM LOCK';
  else if (low === 0x91) key = 'SCROLL LOCK';
  else key = `0x${low.toString(16)}`;
  const mods = [high & 1 ? 'Shift' : '', high & 2 ? 'Ctrl' : '', high & 4 ? 'Alt' : ''].filter(Boolean);
  return [...mods, key].join('+');
}

/**
 * ANSI strings are in the writing system's code page, which the file does not
 * record. They are read as Windows-1252 (Western), which matches LECmd on the
 * sample (0x99 is the trade mark sign). Plain ASCII reads the same either way.
 */
const ansiDecoder = new TextDecoder('windows-1252');
function asciiZ(b: Uint8Array): string {
  const z = b.indexOf(0);
  return ansiDecoder.decode(z >= 0 ? b.subarray(0, z) : b);
}

function parseLinkInfo(r: ByteReader, start: number, warnings: string[]): LinkInfo | undefined {
  const size = r.u32(start);
  if (size < 0x1c || start + size > r.length) { warnings.push(`LinkInfo size ${size} does not fit`); return undefined; }
  const li = new ByteReader(r.slice(start, size));
  const headerSize = li.u32(4);
  const flags = li.u32(8);
  const volOff = li.u32(12);
  const lbpOff = li.u32(16);
  const cnrlOff = li.u32(20);
  const cpsOff = li.u32(24);
  const lbpU = headerSize >= 0x24 ? li.u32(28) : 0;
  const cpsU = headerSize >= 0x24 ? li.u32(32) : 0;
  const out: LinkInfo = { flags, driveType: '', driveSerial: '', volumeLabel: '', localBasePath: '', netName: '', deviceName: '', netProviderType: '', commonPathSuffix: '' };
  const strA = (o: number) => (o && o < li.length ? asciiZ(li.slice(o, li.length - o)) : '');
  const strU = (o: number) => (o && o < li.length ? utf16z(li.slice(o, li.length - o)) : '');
  if (flags & 1 && volOff + 16 <= li.length) {
    const dt = li.u32(volOff + 4);
    out.driveType = DRIVE_TYPES[dt] ?? `Unknown (${dt})`;
    out.driveSerial = li.u32(volOff + 8).toString(16).toUpperCase().padStart(8, '0');
    const labOff = li.u32(volOff + 12);
    if (labOff === 0x14 && volOff + 20 <= li.length) out.volumeLabel = strU(volOff + li.u32(volOff + 16));
    else out.volumeLabel = strA(volOff + labOff);
    out.localBasePath = lbpU ? strU(lbpU) : strA(lbpOff);
  }
  if (flags & 2 && cnrlOff + 20 <= li.length) {
    const c = cnrlOff;
    const cflags = li.u32(c + 4);
    const netOff = li.u32(c + 8);
    const devOff = li.u32(c + 12);
    const prov = li.u32(c + 16);
    if (netOff > 0x14 && c + 28 <= li.length) {
      out.netName = strU(c + li.u32(c + 20));
      out.deviceName = cflags & 1 ? strU(c + li.u32(c + 24)) : '';
    } else {
      out.netName = strA(c + netOff);
      out.deviceName = cflags & 1 ? strA(c + devOff) : '';
    }
    if (cflags & 2) out.netProviderType = `0x${prov.toString(16).toUpperCase().padStart(8, '0')}`;
  }
  out.commonPathSuffix = cpsU ? strU(cpsU) : strA(cpsOff);
  return out;
}

const BLOCK_NAMES: Record<number, string> = {
  0xa0000001: 'Environment variables', 0xa0000002: 'Console', 0xa0000003: 'Tracker', 0xa0000004: 'Console code page',
  0xa0000005: 'Special folder', 0xa0000006: 'Darwin', 0xa0000007: 'Icon environment', 0xa0000008: 'Shim',
  0xa0000009: 'Property store', 0xa000000b: 'Known folder', 0xa000000c: 'Vista and above ID list',
};

/** Parse a shortcut. Throws only when the header itself is not a shortcut. */
export function parseLnk(bytes: Uint8Array): LnkParsed {
  if (bytes.length === 0) throw new Error('Empty file (0 bytes)');
  if (!isLnk(bytes)) {
    if (bytes.every((x) => x === 0)) throw new Error('Every byte is zero, no shortcut data');
    throw new Error('Not a shortcut (header size 0x4C and LNK class ID missing)');
  }
  if (bytes.length < 0x4c) throw new Error(`Too short for a shortcut header (${bytes.length} bytes)`);
  const r = new ByteReader(bytes);
  const warnings: string[] = [];
  const flags = r.u32(0x14);
  const out: LnkParsed = {
    flags,
    flagNames: FLAG_NAMES.filter((_, i) => flags & (1 << i)),
    attributes: r.u32(0x18),
    created: filetimeToString(r.u64(0x1c)),
    accessed: filetimeToString(r.u64(0x24)),
    modified: filetimeToString(r.u64(0x2c)),
    fileSize: r.u32(0x34),
    iconIndex: r.i32(0x38),
    showCommand: SHOW.get(r.u32(0x3c)) ?? `Unknown (${r.u32(0x3c)})`,
    hotKey: hotKeyText(r.u16(0x40)),
    idList: [], idListPath: '', name: '', relativePath: '', workingDir: '', arguments: '', iconLocation: '',
    extra: [], props: [], knownFolder: '', envPath: '', targetPath: '', warnings, length: 0x4c,
  };
  let o = 0x4c;
  if (flags & 0x1) {
    if (o + 2 > r.length) { warnings.push('ID list size is past the end of the file'); return finish(out, o); }
    const n = r.u16(o);
    if (o + 2 + n > r.length) { warnings.push(`ID list size ${n} runs past the end of the file`); return finish(out, r.length); }
    const parsed = parseIdList(r.slice(o + 2, n));
    out.idList = parsed.items;
    out.idListPath = idListPath(parsed.items);
    warnings.push(...parsed.warnings);
    o += 2 + n;
  }
  if (flags & 0x2) {
    if (o + 4 > r.length) { warnings.push('LinkInfo is past the end of the file'); return finish(out, o); }
    out.linkInfo = parseLinkInfo(r, o, warnings);
    const sz = r.u32(o);
    if (!out.linkInfo) return finish(out, o);
    o += sz;
  }
  const unicode = !!(flags & 0x80);
  const keys: [number, keyof LnkParsed][] = [[0x4, 'name'], [0x8, 'relativePath'], [0x10, 'workingDir'], [0x20, 'arguments'], [0x40, 'iconLocation']];
  for (const [bit, key] of keys) {
    if (!(flags & bit)) continue;
    if (o + 2 > r.length) { warnings.push(`String ${key} is past the end of the file`); return finish(out, o); }
    const n = r.u16(o);
    const bytesLen = unicode ? n * 2 : n;
    if (o + 2 + bytesLen > r.length) { warnings.push(`String ${key} (${n} characters) runs past the end of the file`); return finish(out, r.length); }
    (out as unknown as Record<string, string>)[key] = unicode ? utf16(r.slice(o + 2, bytesLen)) : ansiDecoder.decode(r.slice(o + 2, bytesLen));
    o += 2 + bytesLen;
  }
  // Extra data blocks until the terminal block (size < 4).
  while (o + 4 <= r.length) {
    const size = r.u32(o);
    if (size < 4) { o += 4; break; }
    if (size < 8 || o + size > r.length) { warnings.push(`Extra data block at offset ${o} has a size (${size}) that does not fit`); break; }
    const sig = r.u32(o + 4);
    const blk = r.slice(o, size);
    const br = new ByteReader(blk);
    const block: ExtraBlock = { signature: sig, name: BLOCK_NAMES[sig] ?? 'Unknown block', offset: o, size, fields: [] };
    const f = block.fields;
    switch (sig) {
      case 0xa0000001: case 0xa0000006: case 0xa0000007: {
        const a = asciiZ(br.slice(8, 260));
        const u = size >= 788 ? utf16z(br.slice(268, 520)) : '';
        f.push(['Target (ANSI)', a], ['Target (Unicode)', u]);
        if (sig === 0xa0000001) out.envPath = u || a;
        break;
      }
      case 0xa0000003: {
        if (size >= 0x60) {
          const fd = uuidV1(blk, 48);
          const bfd = uuidV1(blk, 80);
          const t: Tracker = {
            machineId: asciiZ(br.slice(16, 16)),
            volumeDroid: guidAt(blk, 32), fileDroid: guidAt(blk, 48),
            birthVolumeDroid: guidAt(blk, 64), birthFileDroid: guidAt(blk, 80),
            fileDroidTime: fd.time, fileDroidMac: fd.mac, birthFileDroidTime: bfd.time, birthFileDroidMac: bfd.mac,
          };
          out.tracker = t;
          f.push(['Machine ID', t.machineId], ['Volume droid', t.volumeDroid], ['File droid', t.fileDroid], ['Birth volume droid', t.birthVolumeDroid], ['Birth file droid', t.birthFileDroid]);
        }
        break;
      }
      case 0xa0000004: if (size >= 12) f.push(['Code page', String(br.u32(8))]); break;
      case 0xa0000005: if (size >= 16) f.push(['Special folder ID', String(br.u32(8))], ['Offset', String(br.u32(12))]); break;
      case 0xa0000008: f.push(['Layer name', utf16z(br.slice(8, size - 8))]); break;
      case 0xa0000009: {
        const ps = parsePropStore(blk, 8, size);
        out.props.push(...ps.props);
        warnings.push(...ps.warnings);
        f.push(['Properties', String(ps.props.length)]);
        break;
      }
      case 0xa000000b: if (size >= 28) { out.knownFolder = guidAt(blk, 8); f.push(['Known folder', out.knownFolder], ['Offset', String(br.u32(24))]); } break;
      case 0xa000000c: {
        const items = parseIdList(br.slice(8, size - 8)).items;
        f.push(['Items', String(items.length)], ['Path', idListPath(items)]);
        break;
      }
      case 0xa0000002: f.push(['Bytes', hex(blk, 64)]); break;
      default: f.push(['Bytes', hex(blk, 64)]);
    }
    out.extra.push(block);
    o += size;
  }
  return finish(out, o);
}

function finish(out: LnkParsed, end: number): LnkParsed {
  out.length = end;
  const li = out.linkInfo;
  const net = li?.netName ? `${li.netName}${li.commonPathSuffix ? `\\${li.commonPathSuffix}` : ''}` : '';
  out.targetPath = li?.localBasePath ? li.localBasePath + (li.commonPathSuffix ?? '') : net || out.idListPath || out.envPath;
  return out;
}

