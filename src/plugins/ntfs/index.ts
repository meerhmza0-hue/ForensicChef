/**
 * NTFS plugin: $MFT, $LogFile, $J (USN journal) with $Max, $Boot and $I30.
 * Files can be loaded together; when $MFT is there, the other views get
 * paths from it. Evidence is only read: big files in slices, small ones
 * whole, fixups applied to private copies.
 */
import type { ArtifactPlugin, Claim, EvidenceFile, OpenedArtifact, PluginContext, SourceRecord, StatusItem } from '../../core/plugin';
import { latin1 } from '../../core/bytes';
import { isNtfsBoot, parseBootSector, type BootSector } from './boot';
import { MftTable } from './mft';
import { parseLogFile, LogTable, isLogFile } from './logfile';
import { UsnTable, parseMax, type MaxInfo } from './usn';
import { parseI30, i30Table, type I30Result } from './i30';
import { PlainTable, type LazyTable } from './table';

export type NtfsKind = 'mft' | 'logfile' | 'usn' | 'max' | 'boot' | 'i30';

export const KIND_LABEL: Record<NtfsKind, string> = {
  mft: '$MFT',
  logfile: '$LogFile',
  usn: '$J (USN journal)',
  max: '$Max (USN journal settings)',
  boot: '$Boot',
  i30: '$I30',
};

const J_NAME = /(^|[\\/:._ -])\$?j$|usnjrnl|\$j[._ -]|^j\.bin$/i;
const MAX_NAME = /(^|[\\/:._ -])\$?max$|usnjrnl.*max/i;

/** Which NTFS file this is, from its first bytes (and the name for $J and $Max). */
export async function ntfsKind(f: EvidenceFile): Promise<NtfsKind | undefined> {
  if (!f.size) return undefined;
  const head = await f.peek(512);
  const sig = latin1(head.subarray(0, 4));
  if (isNtfsBoot(head)) return 'boot';
  if (isLogFile(head)) return 'logfile';
  if (sig === 'FILE' || sig === 'BAAD') return f.size >= 1024 ? 'mft' : undefined;
  if (sig === 'INDX') return 'i30';
  if (MAX_NAME.test(f.name) && f.size >= 32 && f.size <= 64) return 'max';
  if (J_NAME.test(f.name)) return 'usn';
  // An unnamed journal: a version 2/3 USN record right at the start.
  if (head.length >= 0x40) {
    const v = new DataView(head.buffer, head.byteOffset, head.byteLength);
    const len = v.getUint32(0, true);
    const major = v.getUint16(4, true);
    if (len >= 0x3c && len <= 0x1000 && len % 8 === 0 && (major === 2 || major === 3) && v.getUint16(major === 2 ? 0x3a : 0x4a, true) === (major === 2 ? 0x3c : 0x4c)) return 'usn';
  }
  return undefined;
}

export interface NtfsPart {
  kind: NtfsKind;
  file: EvidenceFile;
}

export class NtfsArtifact implements OpenedArtifact {
  readonly pluginId = 'ntfs';
  readonly category = 'NTFS';
  boot?: BootSector;
  bootFile?: EvidenceFile;
  mft?: MftTable;
  log?: LogTable;
  usn?: UsnTable;
  max?: MaxInfo;
  i30: { file: EvidenceFile; res: I30Result; table: PlainTable }[] = [];
  extraTables: LazyTable[] = [];

  constructor(readonly id: string, readonly title: string, readonly subtitle: string, readonly sources: SourceRecord[]) {}

  tables(): LazyTable[] {
    const out: LazyTable[] = [];
    if (this.mft) out.push(this.mft);
    if (this.usn) out.push(this.usn);
    if (this.log) out.push(this.log);
    out.push(...this.extraTables);
    for (const x of this.i30) out.push(x.table);
    return out;
  }

  roots() { return []; }
  findNode() { return undefined; }
  pathTo() { return []; }
  bookmarks() { return []; }
  search() { return []; }
  status(): StatusItem[] {
    const out: StatusItem[] = [];
    if (this.mft?.badFixups) out.push({ label: `${this.mft.badFixups.toLocaleString('en-US')} $MFT records failed the update sequence check`, tone: 'warn' });
    return out;
  }
}

function restartTable(log: LogTable): PlainTable {
  const rows: Record<string, string>[] = [];
  for (const r of log.res.restart) {
    const add = (field: string, value: string) => rows.push({ page: `Restart page at 0x${r.offset.toString(16).toUpperCase()}`, field, value });
    add('Signature', r.magic);
    add('Log file version', `${r.major}.${r.minor}`);
    add('Current LSN', '0x' + r.currentLsn.toString(16).toUpperCase());
    add('Check disk LSN', r.chkdskLsn ? '0x' + r.chkdskLsn.toString(16).toUpperCase() : '0');
    add('Restart area flags', '0x' + r.flags.toString(16).toUpperCase().padStart(4, '0') + (r.flags & 2 ? ' (volume marked clean)' : ''));
    add('Log clients', String(r.logClients));
    add('Sequence number bits', String(r.seqNumberBits));
    add('System page size', String(r.systemPageSize));
    add('Log page size', String(r.logPageSize));
    add('File size stored', r.fileSize.toString());
    add('Record header length', String(r.recordHeaderLength));
    add('Log page data offset', '0x' + r.logPageDataOffset.toString(16).toUpperCase());
    add('Restart log open count', String(r.restartLogOpenCount));
    if (!r.fixupOk) add('Update sequence check', 'failed');
    r.clients.forEach((c, k) => {
      add(`Client ${k} name`, c.name);
      add(`Client ${k} oldest LSN`, '0x' + c.oldestLsn.toString(16).toUpperCase());
      add(`Client ${k} restart LSN`, '0x' + c.clientRestartLsn.toString(16).toUpperCase());
    });
  }
  return new PlainTable('restart', '$LogFile restart pages', 'Both copies of the restart area. Windows writes them in turn; the higher current LSN is the newer one.', [
    { key: 'page', label: 'Page' }, { key: 'field', label: 'Field' }, { key: 'value', label: 'Value', mono: true },
  ], rows);
}

function bootTable(b: BootSector): PlainTable {
  return new PlainTable('boot', 'Boot sector ($Boot)', `${b.fs} boot sector. Boot sectors store no times.`, [
    { key: 'offset', label: 'Offset', mono: true }, { key: 'name', label: 'Field' }, { key: 'value', label: 'Value', mono: true },
    { key: 'meaning', label: 'Meaning' }, { key: 'raw', label: 'Raw bytes', mono: true },
  ], b.fields.map((f) => ({ offset: '0x' + f.offset.toString(16).toUpperCase().padStart(3, '0'), name: f.name, value: f.value, meaning: f.meaning ?? '', raw: f.raw.length > 120 ? f.raw.slice(0, 120) + ' …' : f.raw })));
}

function maxTable(m: MaxInfo): PlainTable {
  return new PlainTable('max', '$Max', 'USN journal settings stored next to $J.', [{ key: 'field', label: 'Field' }, { key: 'value', label: 'Value', mono: true }], [
    { field: 'Maximum size', value: m.maxSize.toString() },
    { field: 'Allocation delta', value: m.allocationDelta.toString() },
    { field: 'USN journal ID', value: '0x' + m.journalId.toString(16).toUpperCase() },
    { field: 'Lowest valid USN', value: m.lowestValidUsn.toString() },
  ]);
}

export const ntfsPlugin: ArtifactPlugin = {
  id: 'ntfs',
  name: 'NTFS',
  description: 'NTFS metadata files: $MFT, $LogFile, $J, $Boot and $I30.',
  route: 'ntfs',
  layout: 'ntfs',
  card: {
    title: 'NTFS',
    summary: 'File records, the change journal and the transaction log from $MFT, $J, $LogFile, $Boot and $I30.',
    icon: ['M4 4h16v16H4z', 'M4 9h16', 'M9 9v11', 'M12 13h5', 'M12 16h5'],
    tone: 'gray',
    accepts: ['$MFT', '$J', '$LogFile', '$Boot', '$I30', '$Max'],
  },
  async claim(files: EvidenceFile[]): Promise<Claim[]> {
    const parts: NtfsPart[] = [];
    for (const f of files) {
      const kind = await ntfsKind(f);
      if (kind) parts.push({ kind, file: f });
    }
    if (!parts.length) return [];
    const order: NtfsKind[] = ['mft', 'usn', 'logfile', 'boot', 'max', 'i30'];
    parts.sort((a, b) => order.indexOf(a.kind) - order.indexOf(b.kind));
    return [{ pluginId: 'ntfs', primary: parts[0].file, related: parts.slice(1).map((p) => p.file), kind: 'NTFS files' }];
  },
  async open(claim: Claim, ctx: PluginContext): Promise<OpenedArtifact> {
    const files = [claim.primary, ...claim.related];
    const kinds = new Map<EvidenceFile, NtfsKind>();
    for (const f of files) kinds.set(f, (await ntfsKind(f))!);
    const sources: SourceRecord[] = [];
    const art = new NtfsArtifact(ctx.newId('ntfs'), files.map((f) => f.name).join(', '), files.map((f) => f.path).join(', '), sources);
    const step = (f: number) => f;
    const small = async (f: EvidenceFile, role: string) => {
      const bytes = await f.read();
      sources.push({ file: f, role, sha256AtLoad: await ctx.hash(bytes) });
      return bytes;
    };
    const total = files.length;
    let k = 0;
    const of = (f: number) => step((k + f) / total) * 0.95;
    // $Boot first: its sizes are used by $LogFile.
    for (const f of files.filter((x) => kinds.get(x) === 'boot')) {
      await ctx.progress?.(`Reading ${f.name}…`, of(0));
      if (art.boot) { k++; continue; }
      art.boot = parseBootSector(await small(f, '$Boot'));
      art.bootFile = f;
      art.extraTables.push(bootTable(art.boot));
      k++;
    }
    for (const f of files.filter((x) => kinds.get(x) === 'mft')) {
      if (art.mft) { k++; continue; }
      art.mft = await MftTable.open(f, (m, p) => ctx.progress?.(m, of(p)));
      sources.push({ file: f, role: '$MFT', sha256AtLoad: art.mft.sha256 });
      k++;
    }
    for (const f of files.filter((x) => kinds.get(x) === 'logfile')) {
      if (art.log) { k++; continue; }
      await ctx.progress?.(`Reading ${f.name}…`, of(0));
      const bytes = await small(f, '$LogFile');
      await ctx.progress?.(`Reading $LogFile pages and records…`, of(0.3));
      const res = parseLogFile(bytes);
      art.log = new LogTable(res, art.boot?.mftRecordSize ?? 1024, art.boot?.clusterSize ?? 4096, !!art.boot?.clusterSize);
      art.extraTables.push(restartTable(art.log));
      k++;
    }
    for (const f of files.filter((x) => kinds.get(x) === 'usn')) {
      if (art.usn) { k++; continue; }
      art.usn = await UsnTable.open(f, (m, p) => ctx.progress?.(m, of(p)));
      sources.push({ file: f, role: '$J', sha256AtLoad: art.usn.sha256 });
      k++;
    }
    for (const f of files.filter((x) => kinds.get(x) === 'max')) {
      if (art.max) { k++; continue; }
      art.max = parseMax(await small(f, '$Max'));
      if (art.max) art.extraTables.push(maxTable(art.max));
      k++;
    }
    let n = 0;
    for (const f of files.filter((x) => kinds.get(x) === 'i30')) {
      await ctx.progress?.(`Reading ${f.name}…`, of(0));
      const bytes = f.size > 256 * 1024 * 1024 ? new Uint8Array(0) : await small(f, '$I30');
      const res = parseI30(bytes, art.boot?.indexRecordSize ?? 4096);
      n++;
      art.i30.push({ file: f, res, table: i30Table(`i30-${n}`, files.filter((x) => kinds.get(x) === 'i30').length > 1 ? `$I30 (${f.name})` : '$I30', res) });
      k++;
    }
    // Paths from $MFT for the other views.
    if (art.mft) {
      const mft = art.mft;
      const pp = (e: number, s: number) => mft.parentPath(e, s).path;
      if (art.usn) art.usn.parentPathOf = pp;
      if (art.log) art.log.lookup = { path: (e) => { const row = e < mft.records ? mft.pathRow[e] : -1; if (row < 0) return ''; const up = mft.parentPath(mft.fnParent.get(row), mft.fnPseq.get(row)).path; return up ? `${up}\\${mft.fnName[row]}` : ''; }, parentPath: pp };
      art.i30 = art.i30.map((x, i) => ({ ...x, table: i30Table(`i30-${i + 1}`, x.table.name, x.res, pp) }));
      if (art.usn) art.usn.notes.push('Parent paths come from the loaded $MFT as it is now. A folder that was deleted or reused since the USN record was written shows no path.');
    } else if (art.usn) {
      art.usn.notes.push('Load the $MFT from the same volume to fill in parent paths.');
    }
    return art;
  },
};
