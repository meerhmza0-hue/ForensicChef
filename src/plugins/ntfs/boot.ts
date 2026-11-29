/**
 * Boot sector (volume boot record) decoder: NTFS $Boot, and for the
 * MBR / GPT card also FAT32, exFAT, BitLocker and ReFS boot sectors.
 * Only reads the bytes. No times are stored in a boot sector.
 */
import { latin1 } from '../../core/bytes';
import { sha256 } from '../../core/hash';
import { dv } from './structs';

export interface BootField {
  offset: number;
  size: number;
  name: string;
  /** Value as stored (number in decimal, text as text). */
  value: string;
  /** Raw bytes in hex, little-endian as on disk. */
  raw: string;
  /** What the value means, when it needs explaining. */
  meaning?: string;
}

export interface BootSector {
  /** NTFS, FAT32, exFAT, BitLocker, ReFS or Unknown. */
  fs: string;
  oem: string;
  fields: BootField[];
  bytesPerSector?: number;
  clusterSize?: number;
  totalSectors?: number;
  mftRecordSize?: number;
  indexRecordSize?: number;
  mftCluster?: number;
  /** Volume serial as Windows tools show it (high-low groups). */
  serial?: string;
  /** The 32-bit serial shown by `vol`, LNK files and Prefetch. */
  serial32?: string;
  signatureOk: boolean;
  bootCodeSha256: string;
}

function rawHex(b: Uint8Array, o: number, n: number): string {
  let s = '';
  for (let i = 0; i < n && o + i < b.length; i++) s += (i ? ' ' : '') + b[o + i].toString(16).padStart(2, '0').toUpperCase();
  return s;
}

function hexOf(n: number | bigint, w: number): string {
  return '0x' + n.toString(16).toUpperCase().padStart(w, '0');
}

/** "DA62-046A-6204-4E27" style grouping of a 64-bit serial. */
function serial64(v: bigint): string {
  const s = v.toString(16).toUpperCase().padStart(16, '0');
  return `${s.slice(0, 4)}-${s.slice(4, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}`;
}

function serial32(v: number): string {
  const s = (v >>> 0).toString(16).toUpperCase().padStart(8, '0');
  return `${s.slice(0, 4)}-${s.slice(4)}`;
}

/** Decode the cluster-count byte used for record sizes: positive = clusters, negative = 2^-n bytes. */
function recordSize(raw: number, cluster: number): number {
  const s = raw > 127 ? raw - 256 : raw;
  return s < 0 ? 2 ** -s : s * cluster;
}

export function isNtfsBoot(b: Uint8Array): boolean {
  return b.length >= 512 && latin1(b.subarray(3, 11)) === 'NTFS    ';
}

/** Which file system a boot sector belongs to, from its signatures only. */
export function bootKind(b: Uint8Array): string {
  if (b.length < 512) return 'Unknown';
  const oem = latin1(b.subarray(3, 11));
  if (oem === 'NTFS    ') return 'NTFS';
  if (oem === '-FVE-FS-') return 'BitLocker';
  if (oem === 'EXFAT   ') return 'exFAT';
  if (oem.startsWith('ReFS')) return 'ReFS';
  if (latin1(b.subarray(0x52, 0x5a)) === 'FAT32   ') return 'FAT32';
  if (latin1(b.subarray(0x36, 0x3b)) === 'FAT16' || latin1(b.subarray(0x36, 0x3b)) === 'FAT12') return latin1(b.subarray(0x36, 0x3b));
  return 'Unknown';
}

export function parseBootSector(b: Uint8Array): BootSector {
  const fs = bootKind(b);
  const v = dv(b);
  const fields: BootField[] = [];
  const add = (offset: number, size: number, name: string, value: string, meaning?: string) =>
    fields.push({ offset, size, name, value, raw: rawHex(b, offset, size), meaning });
  const u8 = (o: number) => b[o];
  const u16 = (o: number) => v.getUint16(o, true);
  const u32 = (o: number) => v.getUint32(o, true);
  const u64 = (o: number) => v.getBigUint64(o, true);
  const oem = b.length >= 11 ? latin1(b.subarray(3, 11)) : '';
  const out: BootSector = { fs, oem, fields, signatureOk: b.length >= 512 && b[510] === 0x55 && b[511] === 0xaa, bootCodeSha256: '' };
  if (b.length < 512) return out;
  add(0, 3, 'Jump instruction', rawHex(b, 0, 3));
  add(3, 8, 'OEM ID', JSON.stringify(oem));

  if (fs === 'NTFS' || fs === 'BitLocker') {
    const bps = u16(0x0b);
    const spcRaw = u8(0x0d);
    const spc = spcRaw > 0x80 ? 2 ** (256 - spcRaw) : spcRaw;
    const cluster = bps * spc;
    add(0x0b, 2, 'Bytes per sector', String(bps));
    add(0x0d, 1, 'Sectors per cluster', String(spcRaw), spcRaw > 0x80 ? `2^${256 - spcRaw} = ${spc} sectors` : `cluster size ${cluster.toLocaleString('en-US')} bytes`);
    add(0x0e, 2, 'Reserved sectors', String(u16(0x0e)));
    add(0x15, 1, 'Media descriptor', hexOf(u8(0x15), 2), u8(0x15) === 0xf8 ? 'fixed disk' : undefined);
    add(0x18, 2, 'Sectors per track', String(u16(0x18)));
    add(0x1a, 2, 'Number of heads', String(u16(0x1a)));
    add(0x1c, 4, 'Hidden sectors', String(u32(0x1c)), 'sectors before this volume on the disk (partition start LBA)');
    if (fs === 'NTFS') {
      const total = u64(0x28);
      const mft = u64(0x30);
      const mirr = u64(0x38);
      const recRaw = u8(0x40);
      const idxRaw = u8(0x44);
      const rec = recordSize(recRaw, cluster);
      const idx = recordSize(idxRaw, cluster);
      const ser = u64(0x48);
      add(0x28, 8, 'Total sectors', total.toString(), `${(Number(total) * bps).toLocaleString('en-US')} bytes`);
      add(0x30, 8, '$MFT cluster number', mft.toString(), `byte offset ${(Number(mft) * cluster).toLocaleString('en-US')} in the volume`);
      add(0x38, 8, '$MFTMirr cluster number', mirr.toString(), `byte offset ${(Number(mirr) * cluster).toLocaleString('en-US')} in the volume`);
      add(0x40, 1, 'MFT record size', hexOf(recRaw, 2), `${rec.toLocaleString('en-US')} bytes`);
      add(0x44, 1, 'Index record size', hexOf(idxRaw, 2), `${idx.toLocaleString('en-US')} bytes`);
      add(0x48, 8, 'Volume serial number', hexOf(ser, 16), `${serial64(ser)}; the low 32 bits ${serial32(Number(ser & 0xffffffffn))} are the serial shown by vol, LNK files and Prefetch`);
      add(0x50, 4, 'Checksum', hexOf(u32(0x50), 8));
      out.bytesPerSector = bps;
      out.clusterSize = cluster;
      out.totalSectors = Number(total);
      out.mftRecordSize = rec;
      out.indexRecordSize = idx;
      out.mftCluster = Number(mft);
      out.serial = serial64(ser);
      out.serial32 = serial32(Number(ser & 0xffffffffn));
    } else {
      add(0x28, 8, 'Total sectors', u64(0x28).toString());
      add(0xa0, 16, 'BitLocker identifier', rawHex(b, 0xa0, 16));
      out.bytesPerSector = bps;
      out.clusterSize = cluster;
      out.totalSectors = Number(u64(0x28)) || u32(0x20) || u16(0x13);
    }
  } else if (fs === 'FAT32' || fs === 'FAT16' || fs === 'FAT12') {
    const bps = u16(0x0b);
    const spc = u8(0x0d);
    add(0x0b, 2, 'Bytes per sector', String(bps));
    add(0x0d, 1, 'Sectors per cluster', String(spc), `cluster size ${(bps * spc).toLocaleString('en-US')} bytes`);
    add(0x0e, 2, 'Reserved sectors', String(u16(0x0e)));
    add(0x10, 1, 'Number of FATs', String(u8(0x10)));
    add(0x15, 1, 'Media descriptor', hexOf(u8(0x15), 2));
    add(0x1c, 4, 'Hidden sectors', String(u32(0x1c)), 'sectors before this volume on the disk');
    const total = u16(0x13) || u32(0x20);
    add(u16(0x13) ? 0x13 : 0x20, u16(0x13) ? 2 : 4, 'Total sectors', String(total));
    const so = fs === 'FAT32' ? 0x43 : 0x27;
    const lo = fs === 'FAT32' ? 0x47 : 0x2b;
    if (fs === 'FAT32') {
      add(0x24, 4, 'Sectors per FAT', String(u32(0x24)));
      add(0x2c, 4, 'Root directory cluster', String(u32(0x2c)));
    }
    const ser = u32(so);
    add(so, 4, 'Volume serial number', hexOf(ser, 8), serial32(ser));
    add(lo, 11, 'Volume label', JSON.stringify(latin1(b.subarray(lo, lo + 11))));
    out.bytesPerSector = bps;
    out.clusterSize = bps * spc;
    out.totalSectors = total;
    out.serial = serial32(ser);
    out.serial32 = serial32(ser);
  } else if (fs === 'exFAT') {
    const bpsShift = u8(0x6c);
    const spcShift = u8(0x6d);
    add(0x40, 8, 'Partition offset (sectors)', u64(0x40).toString());
    add(0x48, 8, 'Volume length (sectors)', u64(0x48).toString());
    add(0x50, 4, 'FAT offset (sectors)', String(u32(0x50)));
    add(0x54, 4, 'FAT length (sectors)', String(u32(0x54)));
    add(0x58, 4, 'Cluster heap offset (sectors)', String(u32(0x58)));
    add(0x5c, 4, 'Cluster count', String(u32(0x5c)));
    add(0x60, 4, 'Root directory cluster', String(u32(0x60)));
    const ser = u32(0x64);
    add(0x64, 4, 'Volume serial number', hexOf(ser, 8), serial32(ser));
    add(0x68, 2, 'File system revision', `${u8(0x69)}.${u8(0x68).toString().padStart(2, '0')}`);
    add(0x6c, 1, 'Bytes per sector shift', String(bpsShift), `${2 ** bpsShift} bytes`);
    add(0x6d, 1, 'Sectors per cluster shift', String(spcShift), `${2 ** spcShift} sectors`);
    out.bytesPerSector = 2 ** bpsShift;
    out.clusterSize = 2 ** (bpsShift + spcShift);
    out.totalSectors = Number(u64(0x48));
    out.serial = serial32(ser);
    out.serial32 = serial32(ser);
  } else if (fs === 'ReFS') {
    add(0x10, 4, 'Identifier', JSON.stringify(latin1(b.subarray(0x10, 0x14))));
    add(0x18, 8, 'Total sectors', u64(0x18).toString());
    add(0x20, 4, 'Bytes per sector', String(u32(0x20)));
    add(0x24, 4, 'Sectors per cluster', String(u32(0x24)));
    add(0x28, 2, 'Version', `${u8(0x28)}.${u8(0x29)}`);
    const ser = u64(0x38);
    add(0x38, 8, 'Volume serial number', hexOf(ser, 16), serial64(ser));
    out.bytesPerSector = u32(0x20);
    out.clusterSize = u32(0x20) * u32(0x24);
    out.totalSectors = Number(u64(0x18));
    out.serial = serial64(ser);
    out.serial32 = serial32(Number(ser & 0xffffffffn));
  }
  const codeStart = fs === 'NTFS' || fs === 'BitLocker' ? 0x54 : fs === 'FAT32' ? 0x5a : fs === 'exFAT' ? 0x78 : 0x3e;
  const code = b.subarray(codeStart, 510);
  out.bootCodeSha256 = [...sha256(code)].map((x) => x.toString(16).padStart(2, '0')).join('');
  add(codeStart, 510 - codeStart, 'Boot code', `${510 - codeStart} bytes`, `SHA-256 ${out.bootCodeSha256}`);
  add(510, 2, 'End of sector marker', rawHex(b, 510, 2), out.signatureOk ? undefined : 'expected 55 AA');
  return out;
}
