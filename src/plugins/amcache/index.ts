/**
 * Amcache plugin: opens Amcache.hve (with Amcache.hve.LOG1/LOG2 when given)
 * and presents programs, files, shortcuts, drivers and devices. Evidence is
 * only read. Transaction logs are applied to an in-memory copy only.
 */
import type { ArtifactPlugin, Claim, EvidenceFile, OpenedArtifact, PluginContext, SourceRecord, StatusItem } from '../../core/plugin';
import { applyTransactionLogs, type RecoveryResult } from '../registry/txlog';
import { AmcacheModel } from './model';

const HIVE_RE = /^amcache\.hve$/i;
const LOG_RE = /^amcache\.hve\.(log|log1|log2)$/i;

function dirOf(path: string): string {
  const i = Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\'));
  return i >= 0 ? path.slice(0, i).toLowerCase() : '';
}

async function isRegf(f: EvidenceFile): Promise<boolean> {
  if (f.size < 4096) return false;
  const b = await f.peek(4);
  return String.fromCharCode(b[0], b[1], b[2], b[3]) === 'regf';
}

export class AmcacheArtifact implements OpenedArtifact {
  readonly pluginId = 'amcache';
  readonly category = 'Amcache';
  constructor(
    readonly id: string,
    readonly title: string,
    readonly subtitle: string,
    readonly sources: SourceRecord[],
    readonly model: AmcacheModel,
    readonly recovery?: RecoveryResult,
  ) {}
  roots() { return []; }
  findNode() { return undefined; }
  pathTo() { return []; }
  bookmarks() { return []; }
  search() { return []; }
  status(): StatusItem[] {
    const out: StatusItem[] = [];
    const base = this.model.hive.base;
    if (this.recovery?.applied) out.push({ label: 'Transaction logs applied in memory', tone: 'info' });
    else if (base.dirty) out.push({ label: 'Hive not closed cleanly: load Amcache.hve.LOG1 and LOG2 too', tone: 'warn' });
    return out;
  }
}

/** Split a batch into Amcache hives, their logs, and everything else. */
export async function sortFiles(files: EvidenceFile[]): Promise<{ hives: EvidenceFile[]; logs: EvidenceFile[]; other: EvidenceFile[] }> {
  const hives: EvidenceFile[] = [];
  const logs: EvidenceFile[] = [];
  const other: EvidenceFile[] = [];
  for (const f of files) {
    if (LOG_RE.test(f.name)) logs.push(f);
    else if (await isRegf(f)) {
      if (HIVE_RE.test(f.name)) hives.push(f);
      else {
        // A renamed copy: accept it when the hive's own stored name says Amcache.hve.
        const b = await f.peek(512);
        let name = '';
        for (let i = 0x30; i + 1 < 0x70; i += 2) { const c = b[i] | (b[i + 1] << 8); if (!c) break; name += String.fromCharCode(c); }
        if (/amcache\.hve$/i.test(name)) hives.push(f);
        else other.push(f);
      }
    } else other.push(f);
  }
  return { hives, logs, other };
}

export const amcachePlugin: ArtifactPlugin = {
  id: 'amcache',
  name: 'Amcache',
  description: 'Program, file, driver and device inventory (Amcache.hve).',
  route: 'amcache',
  layout: 'dashboard',
  card: {
    title: 'Amcache',
    summary: 'Programs, files and drivers recorded in Amcache.hve, with hashes and first-seen times.',
    icon: ['M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3z', 'M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6', 'M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3'],
    tone: 'amber',
    accepts: ['Amcache.hve', 'Amcache.hve.LOG1 / LOG2'],
  },
  async claim(files: EvidenceFile[]): Promise<Claim[]> {
    const { hives, logs } = await sortFiles(files);
    return hives.map((f) => ({
      pluginId: 'amcache',
      primary: f,
      related: logs.filter((l) => dirOf(l.path) === dirOf(f.path) || hives.length === 1),
      kind: 'Amcache hive',
    }));
  },
  async open(claim: Claim, ctx: PluginContext): Promise<OpenedArtifact> {
    await ctx.progress?.(`Reading ${claim.primary.name} into memory…`, 0.01);
    const bytes = await claim.primary.read();
    await ctx.progress?.(`Computing SHA-256 of ${claim.primary.name}…`, 0.05);
    const sources: SourceRecord[] = [{ file: claim.primary, role: 'Amcache hive', sha256AtLoad: await ctx.hash(bytes) }];
    const logs = [];
    for (const l of claim.related) {
      await ctx.progress?.(`Reading ${l.name}…`, 0.1);
      const lb = await l.read();
      sources.push({ file: l, role: 'Transaction log', sha256AtLoad: await ctx.hash(lb) });
      logs.push({ name: l.name, bytes: lb });
    }
    let recovery: RecoveryResult | undefined;
    let use = bytes;
    if (logs.length) {
      await ctx.progress?.('Applying transaction logs to an in-memory copy…', 0.15);
      recovery = applyTransactionLogs(bytes, logs);
      if (recovery.applied && recovery.bytes) use = recovery.bytes;
    }
    const model = await AmcacheModel.open(use, (m, f) => ctx.progress?.(m, 0.2 + f * 0.75));
    return new AmcacheArtifact(ctx.newId('amcache'), claim.primary.name, claim.primary.path, sources, model, recovery);
  },
};
