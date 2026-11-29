/**
 * Prefetch plugin: opens one or many .pf files (or a whole Prefetch folder)
 * as one artifact. Files that are not Prefetch files are left out. Evidence
 * is only read; compressed files are decompressed into a new buffer.
 */
import type { ArtifactPlugin, Claim, EvidenceFile, OpenedArtifact, PluginContext, SourceRecord } from '../../core/plugin';
import { filetimeToString } from '../../core/time';
import { exePath, hashFromName, looksLikePrefetch, parsePrefetch, type PfParsed } from './scca';
import { lookupPrefetchInMft, type MftLookup, type PfMftRecord } from './mftlookup';
import { ntfsKind } from '../ntfs';

export interface PfEntry {
  /** Position in the loaded list, used as a stable id. */
  id: number;
  file: EvidenceFile;
  sha256: string;
  /** Parsed record. Its `body` is emptied after parsing to save memory; reparse() gets it again. */
  pf?: PfParsed;
  error?: string;
  /** Path of the executable, from the files loaded list ('' when not found). */
  exePath: string;
  /** Last run time (the first stored slot) as text, '' when empty. */
  lastRun: string;
  /** Hash in the file name matches the hash stored inside. */
  hashMatch?: boolean;
  /** This file's records in the loaded $MFT (in-use first); empty when none or no $MFT. */
  mft: PfMftRecord[];
}

export class PrefetchArtifact implements OpenedArtifact {
  readonly pluginId = 'prefetch';
  readonly category = 'Prefetch';
  constructor(
    readonly id: string,
    readonly title: string,
    readonly subtitle: string,
    readonly sources: SourceRecord[],
    readonly entries: PfEntry[],
    /** The $MFT loaded with the .pf files, for their file system times. */
    readonly mft?: MftLookup,
  ) {}
  roots() { return []; }
  findNode() { return undefined; }
  pathTo() { return []; }
  bookmarks() { return []; }
  search() { return []; }
  status() { return []; }

  /** Read and parse one file again (for the hex view). Read-only. */
  async reparse(e: PfEntry): Promise<PfParsed> {
    return parsePrefetch(await e.file.read());
  }
}

/** Sort a batch into Prefetch files, $MFT files (for file system times) and the rest, by content. */
export async function prefetchFiles(files: EvidenceFile[]): Promise<{ pf: EvidenceFile[]; mft: EvidenceFile[]; other: EvidenceFile[] }> {
  const pf: EvidenceFile[] = [];
  const mft: EvidenceFile[] = [];
  const other: EvidenceFile[] = [];
  for (const f of files) {
    if (f.size >= 8 && looksLikePrefetch(await f.peek(4096))) pf.push(f);
    else if ((await ntfsKind(f)) === 'mft') mft.push(f);
    else other.push(f);
  }
  return { pf, mft, other };
}

const MFT_ROLE = '$MFT (file system times)';

export const prefetchPlugin: ArtifactPlugin = {
  id: 'prefetch',
  name: 'Prefetch',
  description: 'Run counts, run times, volumes and files loaded, from .pf files.',
  route: 'prefetch',
  layout: 'prefetch',
  card: {
    title: 'Prefetch',
    summary: 'Run counts, last run times and files loaded, from .pf files.',
    icon: ['M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z', 'M12 7v5l3 3'],
    tone: 'teal',
    accepts: ['*.pf', 'Prefetch folder', '$MFT (optional, for MACB times)'],
  },
  async claim(files: EvidenceFile[]): Promise<Claim[]> {
    const { pf, mft } = await prefetchFiles(files);
    if (!pf.length) return [];
    return [{ pluginId: 'prefetch', primary: pf[0], related: [...pf.slice(1), ...mft.slice(0, 1)], kind: 'Prefetch files' }];
  },
  async open(claim: Claim, ctx: PluginContext): Promise<OpenedArtifact> {
    const { pf: all, mft: mftFiles } = await prefetchFiles([claim.primary, ...claim.related]);
    const sources: SourceRecord[] = [];
    const entries: PfEntry[] = [];
    for (let i = 0; i < all.length; i++) {
      const f = all[i];
      if (i % 10 === 0) await ctx.progress?.(`Reading ${f.name} (${i + 1} of ${all.length})…`, (i / all.length) * (mftFiles.length ? 0.2 : 0.95));
      const bytes = await f.read();
      const sha256 = await ctx.hash(bytes);
      sources.push({ file: f, role: 'Prefetch file', sha256AtLoad: sha256 });
      const e: PfEntry = { id: i, file: f, sha256, exePath: '', lastRun: '', mft: [] };
      try {
        const pf = parsePrefetch(bytes);
        e.exePath = exePath(pf);
        e.lastRun = filetimeToString(pf.runTimes[0] ?? 0n);
        const nh = hashFromName(f.name);
        e.hashMatch = nh === undefined ? undefined : nh === pf.hash;
        pf.body = new Uint8Array(0);
        e.pf = pf;
      } catch (err) {
        e.error = err instanceof Error ? err.message : String(err);
      }
      entries.push(e);
    }
    let mft: MftLookup | undefined;
    if (mftFiles.length) {
      mft = await lookupPrefetchInMft(mftFiles[0], (m, f) => ctx.progress?.(m, 0.2 + f * 0.75));
      sources.push({ file: mftFiles[0], role: MFT_ROLE, sha256AtLoad: mft.sha256 });
      for (const e of entries) e.mft = mft.byName.get(e.file.name.toLowerCase()) ?? [];
    }
    const title = all.length === 1 ? all[0].name : `${all.length} Prefetch files`;
    return new PrefetchArtifact(ctx.newId('prefetch'), title, all.length === 1 ? all[0].path : '', sources, entries, mft);
  },
};
