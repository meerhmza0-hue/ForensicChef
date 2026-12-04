/**
 * Event log plugin: Windows XML Event Log files (.evtx). Load one or many
 * logs, or the whole Logs folder. Evidence is only read.
 *
 * Shown (john, 2026-12-04): only what is in the file, as parsed: the
 * System fields and every EventData / UserData item. No message text (it
 * lives in DLLs on the source machine), no time zone tags. Deleted records
 * found in unused space are kept apart ("Recovered Logs").
 */
import type { ArtifactPlugin, Claim, EvidenceFile, OpenedArtifact, PluginContext, SourceRecord } from '../../core/plugin';
import { looksLikeEvtx, parseEvtx, type EvtRecord, type EvtxParsed } from './evtx';
import type { Source } from './query';

export interface LogFile {
  idx: number;
  file: EvidenceFile;
  sha256: string;
  parsed?: EvtxParsed;
  error?: string;
  /** Channel name from the first event, when there is one. */
  channel: string;
}

export interface Ev {
  /** Position in its list (live or recovered). */
  id: number;
  log: number;
  rec: EvtRecord;
  fields: [string, string][];
  map: Map<string, string>;
}

export class EvtxArtifact implements OpenedArtifact {
  readonly pluginId = 'evtx';
  readonly category = 'Event logs';
  constructor(
    readonly id: string,
    readonly title: string,
    readonly subtitle: string,
    readonly sources: SourceRecord[],
    readonly logs: LogFile[],
    readonly events: Ev[],
    readonly recovered: Ev[],
  ) {}
  roots() { return []; }
  findNode() { return undefined; }
  pathTo() { return []; }
  bookmarks() { return []; }
  search() { return []; }
  status() { return []; }
}

/** How the query language reads an event. */
export const EV_SOURCE: Source<Ev> = {
  get: (e, lc) => e.map.get(lc),
  all: (e) => e.fields,
  timeField: 'timecreated',
};

export function isEvtxName(f: EvidenceFile): boolean {
  return /\.evtx$/i.test(f.name);
}

const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));

function makeEv(id: number, log: LogFile, rec: EvtRecord): Ev {
  const fields: [string, string][] = [['File', log.file.name], ...rec.fields, ['RecordNumber', String(rec.recordId)], ['RecordWritten', rec.written], ['Chunk', String(rec.chunk)], ['Offset', '0x' + rec.offset.toString(16).toUpperCase()]];
  if (rec.recovered) {
    fields.push(['RecoveredFrom', rec.recovered.where]);
    if (rec.recovered.sameAsLive !== undefined) fields.push(['SameAsLiveRecord', String(rec.recovered.sameAsLive)]);
  }
  if (rec.error) fields.push(['DecodeError', rec.error]);
  const map = new Map<string, string>();
  for (const [k, v] of fields) if (!map.has(k.toLowerCase())) map.set(k.toLowerCase(), v);
  return { id, log: log.idx, rec, fields, map };
}

export const evtxPlugin: ArtifactPlugin = {
  id: 'evtx',
  name: 'Event logs',
  description: 'Read .evtx files and search them with a pipe query language.',
  route: 'evtx',
  layout: 'evtx',
  card: {
    title: 'Event logs',
    summary: 'Read .evtx files and search them with a pipe query language.',
    icon: ['M8 6h12', 'M8 12h12', 'M8 18h12', 'M4 6h.01', 'M4 12h.01', 'M4 18h.01'],
    tone: 'purple',
    accepts: ['*.evtx', 'Logs folder'],
  },
  async claim(files: EvidenceFile[]): Promise<Claim[]> {
    const got: EvidenceFile[] = [];
    for (const f of files) {
      if (isEvtxName(f)) got.push(f);
      else if (f.size >= 8 && looksLikeEvtx(await f.peek(8))) got.push(f);
    }
    if (!got.length) return [];
    return [{ pluginId: 'evtx', primary: got[0], related: got.slice(1), kind: 'Event logs' }];
  },
  async open(claim: Claim, ctx: PluginContext): Promise<OpenedArtifact> {
    const all = [claim.primary, ...claim.related].sort((a, b) => a.path.localeCompare(b.path));
    const sources: SourceRecord[] = [];
    const logs: LogFile[] = [];
    const events: Ev[] = [];
    const recovered: Ev[] = [];
    const total = all.reduce((s, f) => s + f.size, 0) || 1;
    let done = 0;
    for (let n = 0; n < all.length; n++) {
      const f = all[n];
      await ctx.progress?.(`Reading ${f.name} (${n + 1} of ${all.length})…`, (done / total) * 0.95);
      const bytes = await f.read();
      const sha256 = await ctx.hash(bytes);
      sources.push({ file: f, role: 'Event log', sha256AtLoad: sha256 });
      const log: LogFile = { idx: logs.length, file: f, sha256, channel: '' };
      logs.push(log);
      if (!bytes.length) log.error = 'Empty file (0 bytes)';
      else {
        try {
          log.parsed = parseEvtx(bytes);
        } catch (e) {
          log.error = msg(e);
        }
      }
      if (log.parsed) {
        for (const r of log.parsed.records) events.push(makeEv(events.length, log, r));
        for (const r of log.parsed.recovered) recovered.push(makeEv(recovered.length, log, r));
        log.channel = log.parsed.records.map((r) => r.fields.find(([k]) => k === 'Channel')?.[1]).find((c) => c) ?? '';
      }
      done += f.size;
    }
    const sub = `${logs.length} log${logs.length === 1 ? '' : 's'} · ${events.length.toLocaleString('en-US')} events · ${recovered.length.toLocaleString('en-US')} recovered`;
    return new EvtxArtifact(ctx.newId('evtx'), 'Event logs', sub, sources, logs, events, recovered);
  },
};
