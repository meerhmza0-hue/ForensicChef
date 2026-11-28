/**
 * SRUM plugin: opens SRUDB.dat (an ESE database) and, optionally, the
 * SOFTWARE hive from the same computer to put names next to ids.
 * Evidence is only read. The SOFTWARE hive's transaction logs, if given,
 * are applied to an in-memory copy only.
 */
import type { ArtifactPlugin, Claim, EvidenceFile, OpenedArtifact, PluginContext, SourceRecord, StatusItem } from '../../core/plugin';
import { ESE_SIGNATURE } from '../../core/ese/ese';
import { Hive } from '../registry/hive';
import { applyTransactionLogs } from '../registry/txlog';
import { SrumModel } from './model';
import { pairSoftware } from './software';

const LOG_RE = /^software\.(log|log1|log2)$/i;

export class SrumArtifact implements OpenedArtifact {
  readonly pluginId = 'srum';
  readonly category = 'SRUM';
  constructor(
    readonly id: string,
    readonly title: string,
    readonly subtitle: string,
    readonly sources: SourceRecord[],
    readonly model: SrumModel,
  ) {}
  roots() { return []; }
  findNode() { return undefined; }
  pathTo() { return []; }
  bookmarks() { return []; }
  search() { return []; }
  status(): StatusItem[] {
    const h = this.model.db.header;
    // Only an unclean state is worth a mention.
    const out: StatusItem[] = h.state === 3 ? [] : [{ label: `ESE ${h.stateName.toLowerCase()}`, tone: 'warn' }];
    const p = this.model.pairing;
    if (p) out.push({ label: `Names from ${p.fileName}`, tone: p.matchedSids ? 'info' : 'warn' });
    return out;
  }
}

async function isEse(f: EvidenceFile): Promise<boolean> {
  if (f.size < 8192) return false;
  const b = await f.peek(8);
  return new DataView(b.buffer, b.byteOffset, 8).getUint32(4, true) === ESE_SIGNATURE;
}

async function isRegf(f: EvidenceFile): Promise<boolean> {
  if (f.size < 512) return false;
  const b = await f.peek(4);
  return String.fromCharCode(b[0], b[1], b[2], b[3]) === 'regf';
}

/** Split a batch into SRUM databases and SOFTWARE hive files (hive + logs). */
export async function sortFiles(files: EvidenceFile[]): Promise<{ ese: EvidenceFile[]; software: EvidenceFile[]; other: EvidenceFile[] }> {
  const ese: EvidenceFile[] = [];
  const software: EvidenceFile[] = [];
  const other: EvidenceFile[] = [];
  for (const f of files) {
    if (await isEse(f)) ese.push(f);
    else if ((/^software$/i.test(f.name) || LOG_RE.test(f.name)) && (await isRegf(f))) software.push(f);
    else other.push(f);
  }
  return { ese, software, other };
}

/**
 * Read the SOFTWARE hive (applying its logs in memory if given), pair it with
 * the model and add its files to the artifact's sources.
 */
export async function attachSoftware(art: SrumArtifact, files: EvidenceFile[], ctx: PluginContext): Promise<string> {
  const hiveFile = files.find((f) => /^software$/i.test(f.name));
  if (!hiveFile) throw new Error('No SOFTWARE hive in the selection');
  const bytes = await hiveFile.read();
  const added: SourceRecord[] = [{ file: hiveFile, role: 'SOFTWARE hive (names only)', sha256AtLoad: await ctx.hash(bytes) }];
  const logs = [];
  for (const l of files.filter((f) => LOG_RE.test(f.name))) {
    const lb = await l.read();
    added.push({ file: l, role: 'SOFTWARE transaction log', sha256AtLoad: await ctx.hash(lb) });
    logs.push({ name: l.name, bytes: lb });
  }
  let hive = new Hive(bytes);
  let note = '';
  if (logs.length) {
    const rec = applyTransactionLogs(bytes, logs);
    if (rec.applied && rec.bytes) {
      hive = new Hive(rec.bytes);
      note = ' (transaction logs applied in memory)';
    }
  }
  const p = pairSoftware(art.model, hive, hiveFile.name + note);
  art.model.setPairing(p);
  // Replace any earlier SOFTWARE sources.
  for (let i = art.sources.length - 1; i >= 1; i--) art.sources.splice(i, 1);
  art.sources.push(...added);
  return p.matchedSids
    ? `SOFTWARE paired: ${p.matchedSids} of ${art.model.sidsSeen().size} user SIDs in SRUM found in its ProfileList`
    : 'SOFTWARE loaded, but none of the user SIDs in SRUM are in its ProfileList. It is probably from a different computer, so no user names were added.';
}

export const srumPlugin: ArtifactPlugin = {
  id: 'srum',
  name: 'SRUM',
  description: 'System Resource Usage Monitor database (SRUDB.dat).',
  route: 'srum',
  layout: 'by-app',
  card: {
    title: 'SRUM',
    summary: 'App, network and battery usage per app and user from SRUDB.dat.',
    icon: ['M4 20V10', 'M10 20V4', 'M16 20v-7', 'M22 20H2'],
    tone: 'green',
    accepts: ['SRUDB.dat', 'SOFTWARE (optional)'],
  },
  async claim(files: EvidenceFile[]): Promise<Claim[]> {
    const { ese, software } = await sortFiles(files);
    return ese.map((f, i) => ({ pluginId: 'srum', primary: f, related: i === 0 ? software : [], kind: 'SRUM database' }));
  },
  async open(claim: Claim, ctx: PluginContext): Promise<OpenedArtifact> {
    await ctx.progress?.(`Reading ${claim.primary.name} into memory…`, 0.01);
    const bytes = await claim.primary.read();
    await ctx.progress?.(`Computing SHA-256 of ${claim.primary.name}…`, 0.04);
    const sources: SourceRecord[] = [{ file: claim.primary, role: 'SRUM database', sha256AtLoad: await ctx.hash(bytes) }];
    const model = await SrumModel.open(bytes, (m, f) => ctx.progress?.(m, 0.08 + f * 0.84));
    const art = new SrumArtifact(ctx.newId('srum'), claim.primary.name, claim.primary.path, sources, model);
    if (claim.related.some((f) => /^software$/i.test(f.name))) {
      await ctx.progress?.('Reading SOFTWARE hive for user names…', 0.93);
      await attachSoftware(art, claim.related, ctx);
    }
    return art;
  },
};
