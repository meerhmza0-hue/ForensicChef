/**
 * MBR and GPT readers for exported sector dumps (no disk images). Only the
 * bytes in the loaded files are read; anything outside them is reported as
 * not in the file. Partition tables store no times.
 */
import { guidAt, latin1, utf16z } from '../../core/bytes';
import { sha256 } from '../../core/hash';

export const MBR_TYPES: Record<number, string> = {
  0x00: 'Empty', 0x01: 'FAT12', 0x04: 'FAT16 (under 32 MB)', 0x05: 'Extended (CHS)', 0x06: 'FAT16', 0x07: 'NTFS / exFAT / HPFS',
  0x0b: 'FAT32 (CHS)', 0x0c: 'FAT32 (LBA)', 0x0e: 'FAT16 (LBA)', 0x0f: 'Extended (LBA)', 0x11: 'Hidden FAT12', 0x12: 'OEM recovery / diagnostics',
  0x14: 'Hidden FAT16 (under 32 MB)', 0x16: 'Hidden FAT16', 0x17: 'Hidden NTFS / exFAT', 0x1b: 'Hidden FAT32', 0x1c: 'Hidden FAT32 (LBA)',
  0x1e: 'Hidden FAT16 (LBA)', 0x27: 'Windows recovery (hidden NTFS)', 0x42: 'Windows dynamic disk (LDM)', 0x82: 'Linux swap / Solaris',
  0x83: 'Linux', 0x85: 'Linux extended', 0x8e: 'Linux LVM', 0xa5: 'FreeBSD', 0xa6: 'OpenBSD', 0xa8: 'Apple UFS', 0xa9: 'NetBSD',
  0xab: 'Apple boot', 0xaf: 'Apple HFS / HFS+', 0xee: 'GPT protective', 0xef: 'EFI system', 0xfb: 'VMware VMFS', 0xfd: 'Linux RAID',
};

export const GPT_TYPES: Record<string, string> = {
  '00000000-0000-0000-0000-000000000000': 'Unused entry',
  'C12A7328-F81F-11D2-BA4B-00A0C93EC93B': 'EFI system partition',
  'E3C9E316-0B5C-4DB8-817D-F92DF00215AE': 'Microsoft reserved',
  'EBD0A0A2-B9E5-4433-87C0-68B6B72699C7': 'Microsoft basic data',
  'DE94BBA4-06D1-4D40-A16A-BFD50179D6AC': 'Windows recovery environment',
  '5808C8AA-7E8F-42E0-85D2-E1E90434CFB3': 'Windows LDM metadata',
  'AF9B60A0-1431-4F62-BC68-3311714A69AD': 'Windows LDM data',
  'E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D': 'Windows Storage Spaces',
  '558D43C5-A1AC-43C0-AAC8-D1472B2923D1': 'Windows Storage Replica',
  '21686148-6449-6E6F-744E-656564454649': 'BIOS boot partition',
  '024DEE41-33E7-11D3-9D69-0008C781F39F': 'MBR partition scheme',
  '0FC63DAF-8483-4772-8E79-3D69D8477DE4': 'Linux filesystem data',
  '0657FD6D-A4AB-43C4-84E5-0933C84B4F4F': 'Linux swap',
  'E6D6D379-F507-44C2-A23C-238F2A3DF928': 'Linux LVM',
  'A19D880F-05FC-4D3B-A006-743F0F84911E': 'Linux RAID',
  '4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709': 'Linux root (x86-64)',
  '933AC7E1-2EB4-4F13-B844-0E14E2AEF915': 'Linux /home',
  'BC13C2FF-59E6-4262-A352-B275FD6F7172': 'Linux extended boot',
  'CA7D7CCB-63ED-4C53-861C-1742536059CC': 'Linux LUKS',
  '48465300-0000-11AA-AA11-00306543ECAC': 'Apple HFS+',
  '7C3457EF-0000-11AA-AA11-00306543ECAC': 'Apple APFS',
  '426F6F74-0000-11AA-AA11-00306543ECAC': 'Apple boot',
  '516E7CB4-6ECF-11D6-8FF8-00022D09712B': 'FreeBSD data',
  'AA31E02A-400F-11DB-9590-000C2911D1B8': 'VMware VMFS',
};

export interface MbrEntry {
  index: number;
  /** Byte offset in the file of the 16-byte entry. */
  offset: number;
  status: number;
  chsStart: string;
  type: number;
  chsEnd: string;
  lbaStart: number;
  sectors: number;
  /** Set for entries found in an extended boot record. */
  ebrLba?: number;
  raw: Uint8Array;
}

export interface Mbr {
  diskSignature: number;
  reserved: number;
  bootCode: Uint8Array;
  bootCodeSha256: string;
  bootStrings: string[];
  signatureOk: boolean;
  entries: MbrEntry[];
  /** Extended partition entries followed through the EBR chain (only EBRs inside the file). */
  logical: MbrEntry[];
  /** EBRs the chain points to that are not in the loaded file. */
  missingEbr: number[];
  protective: boolean;
}

function chs(b: Uint8Array, o: number): string {
  const head = b[o];
  const sector = b[o + 1] & 0x3f;
  const cyl = ((b[o + 1] & 0xc0) << 2) | b[o + 2];
  return `${cyl}/${head}/${sector}`;
}

function entryAt(b: Uint8Array, o: number, index: number, ebrLba?: number): MbrEntry {
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  return {
    index, offset: o, status: b[o], chsStart: chs(b, o + 1), type: b[o + 4], chsEnd: chs(b, o + 5),
    lbaStart: v.getUint32(o + 8, true), sectors: v.getUint32(o + 12, true), ebrLba, raw: b.slice(o, o + 16),
  };
}

/** Printable ASCII runs of 4 or more characters (boot code messages). */
export function asciiStrings(b: Uint8Array, min = 4): string[] {
  const out: string[] = [];
  let cur = '';
  for (const x of b) {
    if (x >= 0x20 && x < 0x7f) cur += String.fromCharCode(x);
    else { if (cur.length >= min) out.push(cur); cur = ''; }
  }
  if (cur.length >= min) out.push(cur);
  return out;
}

/** True when sector 0 looks like an MBR (55 AA and four sane entries), not a volume boot sector. */
export function looksLikeMbr(b: Uint8Array): boolean {
  if (b.length < 512 || b[510] !== 0x55 || b[511] !== 0xaa) return false;
  const oem = latin1(b.subarray(3, 11));
  if (/^(NTFS    |-FVE-FS-|EXFAT   |MSDOS|MSWIN|ReFS)/.test(oem)) return false;
  if (latin1(b.subarray(0x52, 0x5a)) === 'FAT32   ' || latin1(b.subarray(0x36, 0x3b)).startsWith('FAT1')) return false;
  for (let i = 0; i < 4; i++) {
    const s = b[446 + i * 16];
    if (s !== 0 && s !== 0x80) return false;
  }
  return true;
}

export function parseMbr(file: Uint8Array, sectorSize = 512): Mbr {
  const v = new DataView(file.buffer, file.byteOffset, file.byteLength);
  const bootCode = file.slice(0, 440);
  const entries = [0, 1, 2, 3].map((i) => entryAt(file, 446 + i * 16, i + 1));
  const mbr: Mbr = {
    diskSignature: v.getUint32(440, true),
    reserved: v.getUint16(444, true),
    bootCode,
    bootCodeSha256: [...sha256(bootCode)].map((x) => x.toString(16).padStart(2, '0')).join(''),
    bootStrings: asciiStrings(bootCode),
    signatureOk: file[510] === 0x55 && file[511] === 0xaa,
    entries,
    logical: [],
    missingEbr: [],
    protective: entries.some((e) => e.type === 0xee),
  };
  // Follow the extended partition chain while the EBRs are inside the file.
  const ext = entries.find((e) => e.type === 0x05 || e.type === 0x0f || e.type === 0x85);
  if (ext) {
    let next = ext.lbaStart;
    let n = 5;
    const seen = new Set<number>();
    while (next && !seen.has(next) && n < 128) {
      seen.add(next);
      const o = next * sectorSize;
      if (o + 512 > file.length) { mbr.missingEbr.push(next); break; }
      if (file[o + 510] !== 0x55 || file[o + 511] !== 0xaa) { mbr.missingEbr.push(next); break; }
      const first = entryAt(file, o + 446, n++, next);
      // The first entry is relative to this EBR.
      first.lbaStart += next;
      mbr.logical.push(first);
      const link = entryAt(file, o + 462, 0, next);
      next = link.type && link.lbaStart ? ext.lbaStart + link.lbaStart : 0;
    }
  }
  return mbr;
}

/** MountedDevices value Windows stores for an MBR partition: disk signature + byte offset. */
export function mountedDevicesMbr(sig: number, startLba: number, sectorSize = 512): string {
  const b = new Uint8Array(12);
  const v = new DataView(b.buffer);
  v.setUint32(0, sig, true);
  v.setBigUint64(4, BigInt(startLba) * BigInt(sectorSize), true);
  return [...b].map((x) => x.toString(16).padStart(2, '0').toUpperCase()).join(' ');
}

/** MountedDevices value Windows stores for a GPT partition: "DMIO:ID:" + the partition GUID bytes. */
export function mountedDevicesGpt(guidBytes: Uint8Array): string {
  return ['44 4D 49 4F 3A 49 44 3A', ...[...guidBytes].map((x) => x.toString(16).padStart(2, '0').toUpperCase())].join(' ');
}

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

export function crc32(b: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < b.length; i++) c = CRC_TABLE[(c ^ b[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

export interface GptEntry {
  index: number;
  offset: number;
  typeGuid: string;
  typeName: string;
  uniqueGuid: string;
  uniqueBytes: Uint8Array;
  firstLba: bigint;
  lastLba: bigint;
  attributes: bigint;
  name: string;
}

export interface GptHeader {
  /** Byte offset of the header in the file. */
  offset: number;
  sectorSize: number;
  revision: string;
  headerSize: number;
  headerCrcStored: number;
  headerCrcCalculated: number;
  reserved: number;
  myLba: bigint;
  alternateLba: bigint;
  firstUsable: bigint;
  lastUsable: bigint;
  diskGuid: string;
  entriesLba: bigint;
  entryCount: number;
  entrySize: number;
  entriesCrcStored: number;
  /** undefined when the entry array is not (fully) in the file. */
  entriesCrcCalculated?: number;
  entries: GptEntry[];
  /** Entries that are in the file, out of entryCount. */
  entriesInFile: number;
  /** The raw entry array, when it is fully in the file. */
  entryBytes?: Uint8Array;
}

/**
 * Read a GPT header at `offset`. Entries are looked for at the LBA the
 * header names, counted from `lbaBase` (the LBA of file offset 0).
 */
export function parseGptHeader(file: Uint8Array, offset: number, sectorSize: number, lbaBase: bigint): GptHeader | undefined {
  if (offset + 92 > file.length || latin1(file.subarray(offset, offset + 8)) !== 'EFI PART') return undefined;
  const v = new DataView(file.buffer, file.byteOffset, file.byteLength);
  const headerSize = v.getUint32(offset + 12, true);
  const hdr = file.slice(offset, offset + Math.min(Math.max(headerSize, 92), sectorSize));
  new DataView(hdr.buffer).setUint32(16, 0, true);
  const g: GptHeader = {
    offset,
    sectorSize,
    revision: `${v.getUint16(offset + 10, true)}.${v.getUint16(offset + 8, true)}`,
    headerSize,
    headerCrcStored: v.getUint32(offset + 16, true),
    headerCrcCalculated: crc32(hdr.subarray(0, headerSize <= hdr.length ? headerSize : hdr.length)),
    reserved: v.getUint32(offset + 20, true),
    myLba: v.getBigUint64(offset + 24, true),
    alternateLba: v.getBigUint64(offset + 32, true),
    firstUsable: v.getBigUint64(offset + 40, true),
    lastUsable: v.getBigUint64(offset + 48, true),
    diskGuid: guidAt(file, offset + 56).replace(/[{}]/g, ''),
    entriesLba: v.getBigUint64(offset + 72, true),
    entryCount: v.getUint32(offset + 80, true),
    entrySize: v.getUint32(offset + 84, true),
    entriesCrcStored: v.getUint32(offset + 88, true),
    entries: [],
    entriesInFile: 0,
  };
  const start = Number(g.entriesLba - lbaBase) * sectorSize;
  const size = g.entryCount * g.entrySize;
  if (start >= 0 && g.entrySize >= 128 && g.entryCount <= 4096) {
    if (start + size <= file.length) {
      g.entriesCrcCalculated = crc32(file.subarray(start, start + size));
      g.entryBytes = file.slice(start, start + size);
    }
    for (let i = 0; i < g.entryCount; i++) {
      const o = start + i * g.entrySize;
      if (o + 128 > file.length) break;
      g.entriesInFile++;
      const type = guidAt(file, o).replace(/[{}]/g, '');
      if (type === '00000000-0000-0000-0000-000000000000') continue;
      g.entries.push({
        index: i + 1,
        offset: o,
        typeGuid: type,
        typeName: GPT_TYPES[type] ?? '',
        uniqueGuid: guidAt(file, o + 16).replace(/[{}]/g, ''),
        uniqueBytes: file.slice(o + 16, o + 32),
        firstLba: v.getBigUint64(o + 32, true),
        lastLba: v.getBigUint64(o + 40, true),
        attributes: v.getBigUint64(o + 48, true),
        name: utf16z(file.subarray(o + 56, o + 128)),
      });
    }
  }
  return g;
}

export function gptAttributeNames(a: bigint, typeGuid: string): string {
  const out: string[] = [];
  if (a & 1n) out.push('Required by the platform');
  if (a & 2n) out.push('No block IO protocol');
  if (a & 4n) out.push('Legacy BIOS bootable');
  const msData = typeGuid === 'EBD0A0A2-B9E5-4433-87C0-68B6B72699C7' || typeGuid === 'DE94BBA4-06D1-4D40-A16A-BFD50179D6AC';
  if (msData) {
    if (a & (1n << 60n)) out.push('Read-only');
    if (a & (1n << 61n)) out.push('Shadow copy');
    if (a & (1n << 62n)) out.push('Hidden');
    if (a & (1n << 63n)) out.push('No drive letter');
  }
  const known = 7n | (msData ? 0xf000000000000000n : 0n);
  const rest = a & ~known;
  if (rest) out.push(`other bits 0x${rest.toString(16).toUpperCase()}`);
  return out.join(', ');
}

/** Find where "EFI PART" sits in a dump: LBA 1 at 512 or 4096, or a lone header. */
export function findGpt(file: Uint8Array): { offset: number; sectorSize: number }[] {
  const out: { offset: number; sectorSize: number }[] = [];
  for (const ss of [512, 4096]) {
    if (ss + 8 <= file.length && latin1(file.subarray(ss, ss + 8)) === 'EFI PART') out.push({ offset: ss, sectorSize: ss });
  }
  return out;
}
