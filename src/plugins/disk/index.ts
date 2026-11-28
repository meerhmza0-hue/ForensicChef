/**
 * MBR / GPT plugin. Accepts exported files only, never disk images:
 *   an MBR dump (sector 0), a GPT dump (sector 0 to 33, or the first 1 MB),
 *   a backup GPT dump (the last 33 sectors), a lone GPT header sector,
 *   and volume boot sectors ($Boot, FAT32, exFAT, BitLocker, ReFS).
 * Files are only read. Partition tables store no times.
 */
import type { ArtifactPlugin, Claim, EvidenceFile, OpenedArtifact, PluginContext, SourceRecord, StatusItem } from '../../core/plugin';
import { latin1 } from '../../core/bytes';
import { bootKind, parseBootSector, type BootSector } from '../ntfs/boot';
import { PlainTable, type LazyTable } from '../ntfs/table';
import { findGpt, gptAttributeNames, looksLikeMbr, MBR_TYPES, mountedDevicesGpt, mountedDevicesMbr, parseGptHeader, parseMbr, type GptHeader, type Mbr } from './parts';

/** Larger files are refused: disk images are not supported. */
export const MAX_DUMP = 64 * 1024 * 1024;

export type DiskKind = 'mbr' | 'gpt-backup' | 'gpt-header' | 'vbr';

export async function diskKind(f: EvidenceFile): Promise<DiskKind | 'too-big' | undefined> {
  if (f.size < 512) return undefined;
  const head = await f.peek(Math.min(f.size, 4608));
  const tail = await f.readRange(Math.max(0, f.size - 4096), Math.min(4096, f.size));
  const isGptAt = (b: Uint8Array, o: number) => o >= 0 && o + 8 <= b.length && latin1(b.subarray(o, o + 8)) === 'EFI PART';
  let kind: DiskKind | undefined;
  if (looksLikeMbr(head)) kind = 'mbr';
  else if (bootKind(head) !== 'Unknown') kind = 'vbr';
  else if (isGptAt(head, 0) && f.size <= 4096) kind = 'gpt-header';
  else if (isGptAt(tail, tail.length - 512) || isGptAt(tail, tail.length - 4096)) kind = 'gpt-backup';
  else if (isGptAt(head, 0)) kind = 'gpt-header';
  if (kind && f.size > MAX_DUMP) return 'too-big';
  return kind;
}

export interface Part {
  scheme: 'MBR' | 'GPT' | 'MBR (logical)';
  index: number;
  type: string;
  typeName: string;
  start: number;
  end: number;
  sectors: number;
  name: string;
  uniqueGuid: string;
  attributes: string;
  active: string;
  mounted: string;
  volume?: { boot: BootSector; file: string; how: string };
}

export class DiskArtifact implements OpenedArtifact {
  readonly pluginId = 'disk';
  readonly category = 'Disk';
  mbr?: Mbr;
  mbrFile?: EvidenceFile;
  gpt?: GptHeader;
  backup?: GptHeader;
  sectorSize = 512;
  /** Bytes of the main dump, for gap contents. */
  dump?: Uint8Array;
  boots: { file: EvidenceFile; boot: BootSector }[] = [];
  parts: Part[] = [];
  gaps: { from: number; to: number; inFile: number; nonZero: number; where: string }[] = [];
  backupDiffs: string[] = [];
  private tableList: LazyTable[] = [];

  constructor(readonly id: string, readonly title: string, readonly subtitle: string, readonly sources: SourceRecord[]) {}

  tables(): LazyTable[] { return this.tableList; }
  roots() { return []; }
  findNode() { return undefined; }
  pathTo() { return []; }
  bookmarks() { return []; }
  search() { return []; }
  status(): StatusItem[] {
    const out: StatusItem[] = [];
    if (this.gpt && this.gpt.headerCrcStored !== this.gpt.headerCrcCalculated) out.push({ label: 'GPT header CRC32 does not match', tone: 'warn' });
    if (this.gpt?.entriesCrcCalculated !== undefined && this.gpt.entriesCrcCalculated !== this.gpt.entriesCrcStored) out.push({ label: 'GPT entry array CRC32 does not match', tone: 'warn' });
    if (this.backup && this.backup.headerCrcStored !== this.backup.headerCrcCalculated) out.push({ label: 'Backup GPT header CRC32 does not match', tone: 'warn' });
    if (this.backup?.entriesCrcCalculated !== undefined && this.backup.entriesCrcCalculated !== this.backup.entriesCrcStored) out.push({ label: 'Backup GPT entry array CRC32 does not match', tone: 'warn' });
    if (this.backupDiffs.length) out.push({ label: 'Backup GPT differs from the primary', tone: 'warn' });
    return out;
  }

  build() {
    const hx = (n: number, w = 8) => '0x' + n.toString(16).toUpperCase().padStart(w, '0');
    const raw = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0').toUpperCase()).join(' ');
    const m = this.mbr;
    const ss = this.sectorSize;
    // Partitions
    if (m) {
      for (const e of [...m.entries, ...m.logical]) {
        if (!e.type && !e.lbaStart && !e.sectors) continue;
        this.parts.push({
          scheme: e.ebrLba !== undefined ? 'MBR (logical)' : 'MBR', index: e.index, type: hx(e.type, 2), typeName: MBR_TYPES[e.type] ?? '',
          start: e.lbaStart, end: e.sectors ? e.lbaStart + e.sectors - 1 : e.lbaStart, sectors: e.sectors, name: '', uniqueGuid: '', attributes: '',
          active: e.status === 0x80 ? 'Yes (0x80)' : e.status ? hx(e.status, 2) : 'No',
          mounted: e.type && e.type !== 0xee && e.type !== 0x05 && e.type !== 0x0f ? mountedDevicesMbr(m.diskSignature, e.lbaStart, ss) : '',
        });
      }
    }
    const g = this.gpt ?? this.backup;
    if (g) {
      for (const e of g.entries) {
        this.parts.push({
          scheme: 'GPT', index: e.index, type: e.typeGuid, typeName: e.typeName, start: Number(e.firstLba), end: Number(e.lastLba),
          sectors: Number(e.lastLba - e.firstLba + 1n), name: e.name, uniqueGuid: e.uniqueGuid, attributes: gptAttributeNames(e.attributes, e.typeGuid),
          active: '', mounted: mountedDevicesGpt(e.uniqueBytes),
        });
      }
    }
    // Match loaded boot sectors to partitions: NTFS/FAT store the partition start as "hidden sectors".
    for (const b of this.boots) {
      const hidden = b.boot.fields.find((f) => f.name === 'Hidden sectors');
      const hs = hidden ? Number(hidden.value) : NaN;
      const p = this.parts.find((x) => x.start === hs && x.type !== '0xEE');
      if (p) { p.volume = { boot: b.boot, file: b.file.name, how: `"Hidden sectors" in ${b.file.name} is ${hs}, this partition's start` }; continue; }
      const q = b.boot.totalSectors ? this.parts.find((x) => x.sectors === b.boot.totalSectors || x.sectors === b.boot.totalSectors! + 1) : undefined;
      if (q) q.volume = { boot: b.boot, file: b.file.name, how: `size match: ${b.file.name} has ${b.boot.totalSectors} total sectors` };
    }
    // Gaps between partitions (GPT: within the usable range; MBR: from sector 1).
    const real = this.parts.filter((p) => p.type !== '0xEE' && p.type !== '0x05' && p.type !== '0x0F' && p.sectors).sort((a, b) => a.start - b.start);
    let cursor = g ? Number(g.firstUsable) : 1;
    const endLimit = g ? Number(g.lastUsable) : undefined;
    const gapAt = (from: number, to: number) => {
      if (to < from) return;
      let inFile = 0;
      let nonZero = 0;
      if (this.dump) {
        const a = from * ss;
        const b = Math.min(this.dump.length, (to + 1) * ss);
        for (let i = a; i < b; i++) { inFile++; if (this.dump[i]) nonZero++; }
      }
      const ext = this.parts.find((p) => (p.type === '0x05' || p.type === '0x0F' || p.type === '0x85') && from >= p.start && to <= p.end);
      this.gaps.push({ from, to, inFile, nonZero, where: ext ? `inside the extended partition (its EBR sectors are here)` : '' });
    };
    for (const p of real) {
      if (p.start > cursor) gapAt(cursor, p.start - 1);
      cursor = Math.max(cursor, p.end + 1);
    }
    if (endLimit !== undefined && cursor <= endLimit) gapAt(cursor, endLimit);
    // Backup vs primary
    if (this.gpt && this.backup) {
      const a = this.gpt;
      const b = this.backup;
      const cmp = (k: string, x: unknown, y: unknown) => { if (String(x) !== String(y)) this.backupDiffs.push(`${k}: primary ${String(x)}, backup ${String(y)}`); };
      cmp('Disk GUID', a.diskGuid, b.diskGuid);
      cmp('First usable LBA', a.firstUsable, b.firstUsable);
      cmp('Last usable LBA', a.lastUsable, b.lastUsable);
      cmp('Entry count', a.entryCount, b.entryCount);
      cmp('Entry array CRC32', hx(a.entriesCrcStored), hx(b.entriesCrcStored));
      cmp('Primary says backup is at', a.alternateLba, b.myLba);
      if (a.entryBytes && b.entryBytes && a.entrySize === b.entrySize) {
        // Compare the raw entries byte for byte (names past their end included).
        const n = Math.min(a.entryBytes.length, b.entryBytes.length) / a.entrySize;
        for (let i = 0; i < n; i++) {
          let first = -1;
          for (let k = 0; k < a.entrySize; k++) if (a.entryBytes[i * a.entrySize + k] !== b.entryBytes[i * a.entrySize + k]) { first = k; break; }
          if (first >= 0) this.backupDiffs.push(`Entry ${i + 1}: raw bytes differ from offset ${first} of the entry`);
        }
      }
    }

    // ---- tables ----
    const size = (n: number) => fmtSize(n * ss);
    this.tableList.push(new PlainTable('parts', 'Partitions', 'Every used partition entry. MountedDevices shows the value Windows keeps for the partition in SYSTEM\\MountedDevices, to match against the Registry viewer.', [
      { key: 'scheme', label: 'Table' }, { key: 'index', label: '#', mono: true }, { key: 'typeName', label: 'Type' }, { key: 'type', label: 'Type ID', mono: true },
      { key: 'name', label: 'Name' }, { key: 'start', label: 'First LBA', mono: true }, { key: 'end', label: 'Last LBA', mono: true }, { key: 'sectors', label: 'Sectors', mono: true },
      { key: 'size', label: 'Size' }, { key: 'active', label: 'Active' }, { key: 'uniqueGuid', label: 'Unique GUID', mono: true }, { key: 'attributes', label: 'Attributes' },
      { key: 'volume', label: 'Boot sector loaded' }, { key: 'serial', label: 'Volume serial', mono: true }, { key: 'mounted', label: 'MountedDevices value (hex)', mono: true },
    ], this.parts.map((p) => ({
      scheme: p.scheme, index: String(p.index), typeName: p.typeName, type: p.type, name: p.name, start: String(p.start), end: String(p.end), sectors: String(p.sectors),
      size: size(p.sectors), active: p.active, uniqueGuid: p.uniqueGuid, attributes: p.attributes,
      volume: p.volume ? `${p.volume.boot.fs} (${p.volume.how})` : '', serial: p.volume?.boot.serial32 ? `${p.volume.boot.serial32}${p.volume.boot.serial && p.volume.boot.serial !== p.volume.boot.serial32 ? ` (${p.volume.boot.serial})` : ''}` : '', mounted: p.mounted,
    }))));
    if (m) {
      const rows: Record<string, string>[] = [
        { offset: '0x000', field: 'Boot code', value: '440 bytes', meaning: `SHA-256 ${m.bootCodeSha256}${m.bootCode.every((x) => !x) ? ' (all zeros)' : ''}`, raw: '' },
        { offset: '0x000', field: 'Text in boot code', value: m.bootStrings.join(' | '), meaning: 'Printable text runs of 4 or more characters, as stored', raw: '' },
        { offset: '0x1B8', field: 'Disk signature', value: hx(m.diskSignature), meaning: 'Windows keeps this in MountedDevices for MBR disks', raw: raw(this.dump!.subarray(0x1b8, 0x1bc)) },
        { offset: '0x1BC', field: 'Reserved', value: hx(m.reserved, 4), meaning: m.reserved === 0x5a5a ? 'copy-protected marker' : '', raw: raw(this.dump!.subarray(0x1bc, 0x1be)) },
      ];
      for (const e of m.entries) rows.push({ offset: '0x' + e.offset.toString(16).toUpperCase(), field: `Partition entry ${e.index}`, value: e.type ? `${hx(e.type, 2)} ${MBR_TYPES[e.type] ?? ''}, start ${e.lbaStart}, ${e.sectors} sectors, CHS ${e.chsStart} to ${e.chsEnd}` : 'empty', meaning: e.status === 0x80 ? 'active (bootable)' : e.status ? `status ${hx(e.status, 2)}` : '', raw: raw(e.raw) });
      for (const e of m.logical) rows.push({ offset: `EBR at LBA ${e.ebrLba}`, field: `Logical partition ${e.index}`, value: `${hx(e.type, 2)} ${MBR_TYPES[e.type] ?? ''}, start ${e.lbaStart}, ${e.sectors} sectors`, meaning: '', raw: raw(e.raw) });
      for (const lba of m.missingEbr) rows.push({ offset: `LBA ${lba}`, field: 'Extended boot record', value: 'not in the loaded file', meaning: 'export that sector to see the logical partitions', raw: '' });
      rows.push({ offset: '0x1FE', field: 'End of sector marker', value: raw(this.dump!.subarray(510, 512)), meaning: m.signatureOk ? '' : 'expected 55 AA', raw: '' });
      this.tableList.push(new PlainTable('mbr', 'MBR', `Sector 0 of the disk${this.mbrFile ? ` (${this.mbrFile.name})` : ''}.${m.protective ? ' Protective MBR: the disk uses GPT.' : ''}`, [
        { key: 'offset', label: 'Offset', mono: true }, { key: 'field', label: 'Field' }, { key: 'value', label: 'Value', mono: true }, { key: 'meaning', label: 'Meaning' }, { key: 'raw', label: 'Raw bytes', mono: true },
      ], rows));
    }
    const headers = [this.gpt, this.backup].filter(Boolean) as GptHeader[];
    if (headers.length) {
      const label = (x: GptHeader) => (x === this.gpt ? 'Primary' : 'Backup');
      const fields: [string, (x: GptHeader) => string][] = [
        ['Revision', (x) => x.revision], ['Header size', (x) => String(x.headerSize)],
        ['Header CRC32 stored', (x) => hx(x.headerCrcStored)], ['Header CRC32 calculated', (x) => hx(x.headerCrcCalculated) + (x.headerCrcCalculated === x.headerCrcStored ? ' (same)' : ' (different)')],
        ['This header at LBA', (x) => x.myLba.toString()], ['Other header at LBA', (x) => x.alternateLba.toString()],
        ['First usable LBA', (x) => x.firstUsable.toString()], ['Last usable LBA', (x) => x.lastUsable.toString()],
        ['Disk GUID', (x) => x.diskGuid], ['Entry array at LBA', (x) => x.entriesLba.toString()],
        ['Entry count', (x) => String(x.entryCount)], ['Entry size', (x) => String(x.entrySize)],
        ['Entry array CRC32 stored', (x) => hx(x.entriesCrcStored)],
        ['Entry array CRC32 calculated', (x) => (x.entriesCrcCalculated === undefined ? `not in the file (${x.entriesInFile} of ${x.entryCount} entries present)` : hx(x.entriesCrcCalculated) + (x.entriesCrcCalculated === x.entriesCrcStored ? ' (same)' : ' (different)'))],
        ['Used entries', (x) => String(x.entries.length)], ['Sector size', (x) => String(x.sectorSize)],
      ];
      const cols = [{ key: 'field', label: 'Field' }, ...headers.map((x) => ({ key: label(x), label: `${label(x)} header`, mono: true }))];
      const rows = fields.map(([f, get]) => ({ field: f, ...Object.fromEntries(headers.map((x) => [label(x), get(x)])) }));
      const notes = this.backupDiffs.length ? [`Differences between primary and backup: ${this.backupDiffs.join('; ')}`] : this.backup && this.gpt && this.gpt.entryBytes && this.backup.entryBytes ? ['Primary and backup agree: same header fields (apart from the ones that name their own location) and byte-identical entries.'] : [];
      this.tableList.push(new PlainTable('gpt', 'GPT header', 'The GUID partition table header(s) as stored.', cols, rows, notes));
    }
    if (this.gaps.length) {
      this.tableList.push(new PlainTable('gaps', 'Unallocated ranges', 'Ranges not covered by any partition, worked out from the partition table. Contents are only read where the loaded file covers them.', [
        { key: 'from', label: 'First LBA', mono: true }, { key: 'to', label: 'Last LBA', mono: true }, { key: 'size', label: 'Size' }, { key: 'inFile', label: 'Bytes in the loaded file', mono: true }, { key: 'nonZero', label: 'Non-zero bytes', mono: true }, { key: 'where', label: 'Note' },
      ], this.gaps.map((x) => ({ from: String(x.from), to: String(x.to), size: size(x.to - x.from + 1), inFile: x.inFile ? x.inFile.toLocaleString('en-US') : 'none', nonZero: x.inFile ? x.nonZero.toLocaleString('en-US') : '', where: x.where }))));
    }
    this.boots.forEach((b, k) => {
      this.tableList.push(new PlainTable(`vbr-${k}`, `Boot sector (${b.file.name})`, `${b.boot.fs} volume boot sector. Boot sectors store no times.`, [
        { key: 'offset', label: 'Offset', mono: true }, { key: 'name', label: 'Field' }, { key: 'value', label: 'Value', mono: true }, { key: 'meaning', label: 'Meaning' }, { key: 'raw', label: 'Raw bytes', mono: true },
      ], b.boot.fields.map((f) => ({ offset: '0x' + f.offset.toString(16).toUpperCase().padStart(3, '0'), name: f.name, value: f.value, meaning: f.meaning ?? '', raw: f.raw.length > 120 ? f.raw.slice(0, 120) + ' …' : f.raw }))));
    });
  }
}

export function fmtSize(n: number): string {
  if (n >= 2 ** 40) return `${(n / 2 ** 40).toFixed(2)} TiB`;
  if (n >= 2 ** 30) return `${(n / 2 ** 30).toFixed(2)} GiB`;
  if (n >= 2 ** 20) return `${(n / 2 ** 20).toFixed(1)} MiB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${n} bytes`;
}

export const diskPlugin: ArtifactPlugin = {
  id: 'disk',
  name: 'MBR / GPT',
  description: 'Partition tables from exported MBR and GPT sectors.',
  route: 'mbr-gpt',
  layout: 'disk',
  card: {
    title: 'MBR / GPT',
    summary: 'Partition table, disk signature, GPT header and entries, and boot sectors, from exported sector files.',
    icon: ['M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z', 'M12 12l6.4-6.4', 'M12 3v9'],
    tone: 'teal',
    accepts: ['MBR dump (sector 0)', 'GPT dump (sectors 0-33)', 'Backup GPT (last 33 sectors)', 'Boot sector / $Boot'],
  },
  async claim(files: EvidenceFile[]): Promise<Claim[]> {
    const mine: EvidenceFile[] = [];
    for (const f of files) {
      const k = await diskKind(f);
      if (k && k !== 'too-big') mine.push(f);
    }
    if (!mine.length) return [];
    return [{ pluginId: 'disk', primary: mine[0], related: mine.slice(1), kind: 'Disk sectors' }];
  },
  async open(claim: Claim, ctx: PluginContext): Promise<OpenedArtifact> {
    const files = [claim.primary, ...claim.related];
    const sources: SourceRecord[] = [];
    const art = new DiskArtifact(ctx.newId('disk'), files.map((f) => f.name).join(', '), files.map((f) => f.path).join(', '), sources);
    for (const f of files) {
      const kind = await diskKind(f);
      if (!kind || kind === 'too-big') continue;
      await ctx.progress?.(`Reading ${f.name}…`);
      const bytes = await f.read();
      sources.push({ file: f, role: kind === 'mbr' ? 'MBR / GPT dump' : kind === 'vbr' ? 'Boot sector' : 'GPT', sha256AtLoad: await ctx.hash(bytes) });
      if (kind === 'mbr' && !art.mbr) {
        const gpts = findGpt(bytes);
        art.sectorSize = gpts[0]?.sectorSize ?? 512;
        art.mbr = parseMbr(bytes, art.sectorSize);
        art.mbrFile = f;
        art.dump = bytes;
        if (gpts[0]) art.gpt = parseGptHeader(bytes, gpts[0].offset, gpts[0].sectorSize, 0n);
      } else if (kind === 'gpt-header' && !art.gpt) {
        const ss = art.sectorSize;
        const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
        art.gpt = parseGptHeader(bytes, 0, ss, v.getBigUint64(24, true));
      } else if (kind === 'gpt-backup') {
        for (const ss of [512, 4096]) {
          const o = bytes.length - ss;
          if (o < 0 || latin1(bytes.subarray(o, o + 8)) !== 'EFI PART') continue;
          const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
          const myLba = v.getBigUint64(o + 24, true);
          const base = myLba - BigInt(bytes.length / ss - 1);
          const g = parseGptHeader(bytes, o, ss, base);
          if (g && g.myLba > g.alternateLba) art.backup = g;
          else if (g && !art.gpt) art.gpt = g;
          break;
        }
      } else if (kind === 'vbr') {
        art.boots.push({ file: f, boot: parseBootSector(bytes) });
      }
    }
    art.build();
    return art;
  },
};
