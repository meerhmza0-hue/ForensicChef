/**
 * Recycle Bin plugin: $I files (metadata) paired with their $R content
 * (a file, or a folder of files). Load a whole $Recycle.Bin folder, one SID
 * folder, or loose $I/$R files. Evidence is only read.
 *
 * Left out without parsing (john, 2026-12-04): $I30 index files (not used
 * for anything) and any file that is not a $I/$R item or inside a $R folder
 * (desktop.ini and so on).
 */
import type { ArtifactPlugin, Claim, EvidenceFile, OpenedArtifact, PluginContext, SourceRecord } from '../../core/plugin';
import { BIG_FILE } from '../../core/loader';
import { filetimeToString } from '../../core/time';
import { baseName, parseIFile, rbSuffix, type IParsed } from './ifile';

export interface RFileEntry {
  /** Path inside the $R folder ("" for a $R file itself), "/" separated. */
  rel: string;
  file: EvidenceFile;
  sha256: string;
}

export interface RbItem {
  id: number;
  /** User SID from the folder name ('' when the files were loaded loose). */
  sid: string;
  /** Folder the $I/$R sit in, as loaded ("/" separated, '' for loose files). */
  dir: string;
  /** Random part plus extension, e.g. "DPAMWQ" or "92PEYI.gif". */
  suffix: string;
  iFile?: EvidenceFile;
  iSha?: string;
  i?: IParsed;
  iError?: string;
  /** Deletion time text (UTC), '' when unknown. */
  deleted: string;
  rName?: string;
  rKind?: 'file' | 'folder';
  /** The $R file, or every file found inside the $R folder. */
  rFiles: RFileEntry[];
  /** Total bytes of the $R (file size, or sum of the folder's files). */
  rSize: number;
}

export type RStatus = 'found' | 'missing' | 'empty' | 'no-i';

export function rStatus(x: RbItem): RStatus {
  if (!x.iFile) return 'no-i';
  if (!x.rName) return 'missing';
  if (x.rSize === 0) return 'empty';
  return 'found';
}

/** Name for a download: the original name from the $I, else the $R name. */
export function downloadName(x: RbItem): string {
  const orig = x.i ? baseName(x.i.path) : '';
  return orig || x.rName || 'recovered';
}

export class RecycleBinArtifact implements OpenedArtifact {
  readonly pluginId = 'recyclebin';
  readonly category = 'Recycle Bin';
  constructor(
    readonly id: string,
    readonly title: string,
    readonly subtitle: string,
    readonly sources: SourceRecord[],
    readonly items: RbItem[],
    /** SID folders seen in what was loaded, with or without items. */
    readonly sids: string[],
  ) {}
  roots() { return []; }
  findNode() { return undefined; }
  pathTo() { return []; }
  bookmarks() { return []; }
  search() { return []; }
  status() { return []; }

  /** Read the $I bytes again (for the hex view). Read-only. */
  async iBytes(x: RbItem): Promise<Uint8Array> {
    return x.iFile ? x.iFile.read() : new Uint8Array(0);
  }
}

const SID_RE = /^S-1-\d+(-\d+)*$/i;

function segs(f: EvidenceFile): string[] {
  return f.path.split(/[\\/]/).filter(Boolean);
}

/** Where a file sits in the bin: a $I/$R item itself, inside a $R folder, or neither. */
export function classify(f: EvidenceFile): { kind: 'I' | 'R'; dir: string; suffix: string; rel: string; rName: string } | undefined {
  const s = segs(f);
  if (!s.length) return undefined;
  if (/^\$I30$/i.test(s[s.length - 1])) return undefined;
  // Inside a $R folder: the first $R segment that is not the last one.
  for (let i = 0; i < s.length - 1; i++) {
    const r = rbSuffix(s[i]);
    if (r?.kind === 'R') return { kind: 'R', dir: s.slice(0, i).join('/'), suffix: r.suffix, rel: s.slice(i + 1).join('/'), rName: s[i] };
  }
  const r = rbSuffix(s[s.length - 1]);
  if (!r) return undefined;
  return { kind: r.kind, dir: s.slice(0, -1).join('/'), suffix: r.suffix, rel: '', rName: s[s.length - 1] };
}

export function recycleBinFiles(files: EvidenceFile[]): EvidenceFile[] {
  return files.filter((f) => classify(f));
}

function sidOf(dir: string): string {
  const last = dir.split('/').pop() ?? '';
  return SID_RE.test(last) ? last : '';
}

export const recycleBinPlugin: ArtifactPlugin = {
  id: 'recyclebin',
  name: 'Recycle Bin',
  description: 'Original paths, sizes and deletion times from $I files, paired with the $R content.',
  route: 'recyclebin',
  layout: 'recyclebin',
  card: {
    title: 'Recycle Bin',
    summary: 'Original paths, sizes and deletion times from $I files, with the $R content to download.',
    icon: ['M4 7h16', 'M9 7V4h6v3', 'M6 7l1 13h10l1-13'],
    tone: 'orange',
    accepts: ['$I*', '$R*', '$Recycle.Bin folder'],
  },
  async claim(files: EvidenceFile[]): Promise<Claim[]> {
    const rb = recycleBinFiles(files);
    if (!rb.length) return [];
    return [{ pluginId: 'recyclebin', primary: rb[0], related: rb.slice(1), kind: 'Recycle Bin files' }];
  },
  async open(claim: Claim, ctx: PluginContext): Promise<OpenedArtifact> {
    const all = [claim.primary, ...claim.related];
    const sources: SourceRecord[] = [];
    const byKey = new Map<string, RbItem>();
    const sidSet = new Set<string>();
    const item = (dir: string, suffix: string): RbItem => {
      const key = `${dir.toLowerCase()}|${suffix.toLowerCase()}`;
      let x = byKey.get(key);
      if (!x) {
        x = { id: byKey.size, sid: sidOf(dir), dir, suffix, deleted: '', rFiles: [], rSize: 0 };
        byKey.set(key, x);
      }
      return x;
    };
    let done = 0;
    const total = all.reduce((s, f) => s + f.size, 0) || 1;
    for (let n = 0; n < all.length; n++) {
      const f = all[n];
      const c = classify(f)!;
      if (n % 20 === 0) await ctx.progress?.(`Reading ${f.name} (${n + 1} of ${all.length})…`, (done / total) * 0.95);
      const sid = sidOf(c.dir);
      if (sid) sidSet.add(sid);
      const x = item(c.dir, c.suffix);
      if (c.kind === 'I') {
        const bytes = await f.read();
        const sha256 = await ctx.hash(bytes);
        sources.push({ file: f, role: '$I file', sha256AtLoad: sha256 });
        x.iFile = f;
        x.iSha = sha256;
        try {
          x.i = parseIFile(bytes);
          x.deleted = filetimeToString(x.i.deleted);
        } catch (err) {
          x.iError = err instanceof Error ? err.message : String(err);
        }
      } else {
        const sha256 = f.size > BIG_FILE && ctx.hashFile ? await ctx.hashFile(f) : await ctx.hash(await f.read());
        sources.push({ file: f, role: c.rel ? `File in ${c.rName}` : '$R file', sha256AtLoad: sha256 });
        x.rName = c.rName;
        x.rKind = c.rel ? 'folder' : 'file';
        x.rFiles.push({ rel: c.rel, file: f, sha256 });
        x.rSize += f.size;
      }
      done += f.size;
    }
    // Folder names in a loaded $Recycle.Bin with no item files still count as users.
    for (const f of all) for (const s of segs(f)) if (SID_RE.test(s)) sidSet.add(s);
    const items = [...byKey.values()];
    for (const x of items) x.rFiles.sort((a, b) => a.rel.localeCompare(b.rel));
    const nI = items.filter((x) => x.iFile).length;
    const title = all.length === 1 ? claim.primary.name : `Recycle Bin, ${nI} $I file${nI === 1 ? '' : 's'}`;
    return new RecycleBinArtifact(ctx.newId('recyclebin'), title, '', sources, items, [...sidSet].sort());
  },
};
