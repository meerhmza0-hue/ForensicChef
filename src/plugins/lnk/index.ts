/**
 * LNK and Jump List plugin: loose .lnk shortcuts, AutomaticDestinations
 * and CustomDestinations jump lists. Load a whole Recent folder, either
 * Destinations folder, or loose files. Evidence is only read.
 *
 * Left out without parsing: anything else in the folder ($I30 index files,
 * desktop.ini, 8.3 "*.copy0" duplicates). Empty (0 byte) and all-zero
 * files that are claimed are listed as "no data" (john, 2026-12-04).
 */
import type { ArtifactPlugin, Claim, EvidenceFile, OpenedArtifact, PluginContext, SourceRecord } from '../../core/plugin';
import { parseAutomatic, parseCustom, type AutoJumpList, type CustomJumpList, type DestEntry } from './jumplist';
import { parseLnk, type LnkParsed } from './lnk';

export type FileKind = 'lnk' | 'auto' | 'custom';
export type Source = '.lnk' | 'Automatic' | 'Custom';

export interface JlFile {
  idx: number;
  file: EvidenceFile;
  sha256: string;
  kind: FileKind;
  /** Jump list AppID from the file name ('' for .lnk). */
  appId: string;
  auto?: AutoJumpList;
  custom?: CustomJumpList;
  /** Why the file could not be read, if so. */
  error?: string;
  /** Why the file holds no data, if so (0 bytes, all zeros, empty jump list). */
  empty?: string;
  rows: number[];
}

export interface ShortcutRow {
  id: number;
  source: Source;
  fileIdx: number;
  lnk?: LnkParsed;
  /** Why no shortcut could be read here. */
  error?: string;
  /** The shortcut's own bytes (the whole .lnk, the stream, or the slice of a custom list). */
  bytes: Uint8Array;
  dest?: DestEntry;
  streamName?: string;
  category?: string;
}

export class LnkArtifact implements OpenedArtifact {
  readonly pluginId = 'lnk';
  readonly category = 'LNK and Jump Lists';
  constructor(
    readonly id: string,
    readonly title: string,
    readonly subtitle: string,
    readonly sources: SourceRecord[],
    readonly files: JlFile[],
    readonly rows: ShortcutRow[],
  ) {}
  roots() { return []; }
  findNode() { return undefined; }
  pathTo() { return []; }
  bookmarks() { return []; }
  search() { return []; }
  status() { return []; }
}

export function fileKind(f: EvidenceFile): FileKind | undefined {
  const n = f.name;
  if (/\.lnk$/i.test(n)) return 'lnk';
  if (/\.automaticDestinations-ms$/i.test(n)) return 'auto';
  if (/\.customDestinations-ms(~RF[0-9a-f]+\.TMP)?$/i.test(n)) return 'custom';
  // Windows writes a custom jump list to a .temp file in the same folder before renaming it.
  const segs = f.path.split(/[\\/]/);
  if (/\.temp$/i.test(n) && segs.length > 1 && /^CustomDestinations$/i.test(segs[segs.length - 2])) return 'custom';
  return undefined;
}

export function lnkFiles(files: EvidenceFile[]): EvidenceFile[] {
  return files.filter((f) => fileKind(f));
}

function appIdOf(name: string): string {
  const m = /^([0-9a-f]+)\.(automatic|custom)Destinations-ms/i.exec(name);
  return m ? m[1].toLowerCase() : '';
}

const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));

export const lnkPlugin: ArtifactPlugin = {
  id: 'lnk',
  name: 'LNK and Jump Lists',
  description: 'Target paths, volume details and times from shortcut files and jump lists.',
  route: 'lnk',
  layout: 'lnk',
  card: {
    title: 'LNK and Jump Lists',
    summary: 'Target paths, volume details and times from shortcut files and jump lists.',
    icon: ['M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1', 'M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1'],
    tone: 'red',
    accepts: ['*.lnk', '*.automaticDestinations-ms', '*.customDestinations-ms', 'Recent folder'],
  },
  async claim(files: EvidenceFile[]): Promise<Claim[]> {
    const got = lnkFiles(files);
    if (!got.length) return [];
    return [{ pluginId: 'lnk', primary: got[0], related: got.slice(1), kind: 'Shortcuts and jump lists' }];
  },
  async open(claim: Claim, ctx: PluginContext): Promise<OpenedArtifact> {
    const all = [claim.primary, ...claim.related].sort((a, b) => a.path.localeCompare(b.path));
    const sources: SourceRecord[] = [];
    const files: JlFile[] = [];
    const rows: ShortcutRow[] = [];
    const total = all.reduce((s, f) => s + f.size, 0) || 1;
    let done = 0;
    for (let n = 0; n < all.length; n++) {
      const f = all[n];
      const kind = fileKind(f)!;
      if (n % 25 === 0) await ctx.progress?.(`Reading ${f.name} (${n + 1} of ${all.length})…`, (done / total) * 0.95);
      const bytes = await f.read();
      const sha256 = await ctx.hash(bytes);
      sources.push({ file: f, role: kind === 'lnk' ? 'Shortcut' : kind === 'auto' ? 'Automatic jump list' : 'Custom jump list', sha256AtLoad: sha256 });
      const jf: JlFile = { idx: files.length, file: f, sha256, kind, appId: appIdOf(f.name), rows: [] };
      files.push(jf);
      const add = (r: Omit<ShortcutRow, 'id' | 'fileIdx'>) => {
        const row: ShortcutRow = { ...r, id: rows.length, fileIdx: jf.idx };
        rows.push(row);
        jf.rows.push(row.id);
      };
      if (kind === 'lnk') {
        let lnk: LnkParsed | undefined;
        let error: string | undefined;
        try { lnk = parseLnk(bytes); } catch (e) { error = msg(e); }
        if (bytes.length === 0) jf.empty = 'Empty (0 bytes)';
        else if (bytes.every((x) => x === 0)) jf.empty = 'Every byte is zero, no data';
        else if (error) jf.error = error;
        add({ source: '.lnk', lnk, error: jf.empty ?? error, bytes });
      } else if (kind === 'auto') {
        try {
          const a = parseAutomatic(bytes);
          jf.auto = a;
          if (a.empty) jf.empty = a.empty;
          const byStream = new Map(a.entries.map((e) => [e.streamName, e]));
          for (const e of a.entries) {
            const s = a.lnks.get(e.streamName);
            add({ source: 'Automatic', dest: e, streamName: e.streamName, lnk: s?.lnk, error: s ? s.error : `No stream "${e.streamName}" for this DestList entry`, bytes: s?.bytes ?? new Uint8Array(0) });
          }
          for (const name of a.orphanStreams) {
            const s = a.lnks.get(name)!;
            if (!byStream.has(name)) add({ source: 'Automatic', streamName: name, lnk: s.lnk, error: s.error, bytes: s.bytes });
          }
        } catch (e) {
          if (bytes.length && bytes.every((x) => x === 0)) jf.empty = 'Every byte is zero, no data';
          else jf.error = msg(e);
        }
      } else {
        try {
          const c = parseCustom(bytes);
          jf.custom = c;
          if (c.empty) jf.empty = c.empty;
          for (const e of c.entries) add({ source: 'Custom', category: e.category, lnk: e.lnk, error: e.error, bytes: e.bytes });
        } catch (e) {
          jf.error = msg(e);
        }
      }
      done += f.size;
    }
    const nl = files.filter((x) => x.kind === 'lnk').length;
    const nj = files.length - nl;
    const title = all.length === 1 ? claim.primary.name : `${nl} shortcut${nl === 1 ? '' : 's'}, ${nj} jump list${nj === 1 ? '' : 's'}`;
    return new LnkArtifact(ctx.newId('lnk'), title, '', sources, files, rows);
  },
};
