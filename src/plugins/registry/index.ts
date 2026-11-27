/**
 * Registry plugin: opens regf hives (with their transaction logs) and
 * presents keys, values, deleted entries and bookmarks.
 */
import type {
  ArtifactPlugin, Bookmark, Claim, EvidenceFile, OpenedArtifact, PluginContext, ResultTable, Row,
  SearchHit, SourceRecord, StatusItem, TreeNode,
} from '../../core/plugin';
import { hex32 } from '../../core/bytes';
import { filetimeToString } from '../../core/time';
import { Hive, RegKey, RegValue } from './hive';
import { applyTransactionLogs, type RecoveryResult } from './txlog';
import { scanDeleted, type DeletedScan } from './deleted';
import { detectHiveKind, type HiveKind } from './detect';
import { decodeValue, typeName } from './values';
import type { BookmarkDef } from './bookmarks/util';
import { NTUSER_BOOKMARKS } from './bookmarks/ntuser';
import { SYSTEM_BOOKMARKS } from './bookmarks/system';
import { SOFTWARE_BOOKMARKS } from './bookmarks/software';
import { SAM_BOOKMARKS } from './bookmarks/sam';

const LOG_RE = /^(.*)\.(log|log1|log2)$/i;

const BOOKMARKS_BY_KIND: Partial<Record<HiveKind, BookmarkDef[]>> = {
  NTUSER: NTUSER_BOOKMARKS,
  SYSTEM: SYSTEM_BOOKMARKS,
  SOFTWARE: SOFTWARE_BOOKMARKS,
  SAM: SAM_BOOKMARKS,
};

function dirOf(path: string): string {
  const i = Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\'));
  return i >= 0 ? path.slice(0, i).toLowerCase() : '';
}

export const VALUE_COLUMNS = [
  { key: 'name', label: 'Name' },
  { key: 'type', label: 'Type' },
  { key: 'data', label: 'Data', mono: true },
  { key: 'size', label: 'Size' },
];

function valueRow(v: RegValue): Row {
  const data = v.data();
  const dec = decodeValue(v.type, data);
  const details: [string, string][] = [
    ['Name', v.name || '(default)'],
    ['Type', `${typeName(v.type)} (${v.type >>> 0})`],
    ['Decoded', dec.full],
    ['Size', `${v.size} bytes${v.inline ? ' (stored inside the value record)' : ''}`],
    ['Value cell offset', hex32(v.offset)],
  ];
  if (!v.inline) details.push(['Data cell offset', hex32(v.dataOffset)]);
  if (v.dataNote) details.push(['Note', v.dataNote]);
  if (v.deleted) details.push(['State', 'Recovered from unallocated space']);
  return {
    key: v.name,
    cells: { name: v.name || '(default)', type: typeName(v.type), data: dec.display, size: String(v.size) },
    bytes: data,
    details,
    tone: v.deleted ? 'deleted' : v.dataNote ? 'warn' : undefined,
  };
}

function keyTable(k: RegKey, title?: string): ResultTable {
  const notes: string[] = [];
  if (k.deleted) notes.push('This key was recovered from unallocated space. Its values may be partly overwritten.');
  const cls = k.className;
  const sub = [
    k.path ? k.path : '(root)',
    `last write ${filetimeToString(k.lastWritten) || '(none)'} UTC`,
    `${k.subkeyCount} subkeys`,
    `${k.valueCount} values`,
    cls ? `class "${cls}"` : '',
    `cell ${hex32(k.offset)}`,
  ].filter(Boolean);
  return { title: title || k.name, subtitle: sub.join(' · '), columns: VALUE_COLUMNS, rows: k.values().map(valueRow), notes };
}

interface HiveView {
  id: 'applied' | 'raw';
  label: string;
  hive: Hive;
  deleted?: DeletedScan;
}

class RegistryArtifact implements OpenedArtifact {
  readonly pluginId = 'registry';
  id: string;
  title: string;
  subtitle: string;
  sources: SourceRecord[];
  kind: HiveKind;
  recovery?: RecoveryResult;
  viewsById = new Map<string, HiveView>();
  activeView: string;
  views?: { id: string; label: string }[];
  private nodeCache = new Map<string, TreeNode>();

  constructor(id: string, file: EvidenceFile, sources: SourceRecord[], raw: Hive, kind: HiveKind, recovery?: RecoveryResult, applied?: Hive) {
    this.id = id;
    this.title = file.name;
    this.subtitle = file.path;
    this.sources = sources;
    this.kind = kind;
    this.recovery = recovery;
    this.viewsById.set('raw', { id: 'raw', label: 'Raw file', hive: raw });
    if (applied) {
      this.viewsById.set('applied', { id: 'applied', label: 'Logs applied', hive: applied });
      this.views = [
        { id: 'applied', label: 'Logs applied' },
        { id: 'raw', label: 'Raw file' },
      ];
      this.activeView = 'applied';
    } else {
      this.activeView = 'raw';
    }
  }

  get category(): string {
    return ['SAM', 'SOFTWARE', 'SYSTEM', 'NTUSER'].includes(this.kind) ? this.kind : 'Other';
  }

  get view(): HiveView {
    return this.viewsById.get(this.activeView)!;
  }

  get hive(): Hive {
    return this.view.hive;
  }

  setView(id: string) {
    if (this.viewsById.has(id)) {
      this.activeView = id;
      this.nodeCache.clear();
    }
  }

  deletedScan(): DeletedScan {
    const v = this.view;
    if (!v.deleted) v.deleted = scanDeleted(v.hive);
    return v.deleted;
  }

  keyNodeId(k: RegKey): string {
    return `${this.activeView}:${k.deleted ? 'd' : 'k'}:${k.offset}`;
  }

  private keyNode(k: RegKey): TreeNode {
    const id = this.keyNodeId(k);
    const cached = this.nodeCache.get(id);
    if (cached) return cached;
    const node: TreeNode = {
      id,
      label: k.isRoot ? `${k.name} (root)` : k.name,
      hint: filetimeToString(k.lastWritten),
      tone: k.deleted ? 'deleted' : undefined,
      hasChildren: !k.deleted && k.subkeyCount > 0,
      children: () => (k.deleted ? [] : k.subkeys().map((s) => this.keyNode(s))),
      table: () => keyTable(k, k.deleted ? k.path : undefined),
    };
    this.nodeCache.set(id, node);
    return node;
  }

  private deletedRoot(): TreeNode {
    const id = `${this.activeView}:deleted`;
    const cached = this.nodeCache.get(id);
    if (cached) return cached;
    const node: TreeNode = {
      id,
      label: 'Deleted / unallocated',
      tone: 'warn',
      hasChildren: true,
      children: () => {
        const scan = this.deletedScan();
        const kids = scan.keys.map((k) => {
          const n = this.keyNode(k);
          return { ...n, label: k.path || k.name };
        });
        kids.forEach((n) => this.nodeCache.set(n.id, n));
        return kids;
      },
      table: () => {
        const scan = this.deletedScan();
        return {
          title: 'Deleted / unallocated',
          subtitle: `${scan.keys.length} deleted keys · ${scan.orphanValues.length} deleted values with no recovered key`,
          columns: VALUE_COLUMNS,
          rows: scan.orphanValues.map((v) => ({ ...valueRow(v), key: `${v.offset}` })),
          notes: [
            'Deleted keys are listed in the tree under this node.',
            'The table shows deleted values whose key could not be recovered.',
            'Recovered data may be partly overwritten. Treat it as a lead and confirm it elsewhere.',
          ],
        };
      },
    };
    this.nodeCache.set(id, node);
    return node;
  }

  roots(): TreeNode[] {
    return [this.keyNode(this.hive.root()), this.deletedRoot()];
  }

  findNode(nodeId: string): TreeNode | undefined {
    const cached = this.nodeCache.get(nodeId);
    if (cached) return cached;
    const [view, type, off] = nodeId.split(':');
    if (view !== this.activeView) return undefined;
    if (type === 'deleted') return this.deletedRoot();
    const k = this.hive.keyAt(Number(off), type === 'd');
    return k ? (type === 'd' ? { ...this.keyNode(k), label: k.path || k.name } : this.keyNode(k)) : undefined;
  }

  pathTo(nodeId: string): string[] {
    const [, type, off] = nodeId.split(':');
    if (type === 'd') return [this.deletedRoot().id, nodeId];
    if (type !== 'k') return [nodeId];
    const out: string[] = [];
    let k = this.hive.keyAt(Number(off));
    const seen = new Set<number>();
    while (k && !seen.has(k.offset)) {
      seen.add(k.offset);
      out.push(this.keyNodeId(k));
      if (k.isRoot) break;
      k = k.parent();
    }
    return out.reverse();
  }

  bookmarks(): Bookmark[] {
    const defs = BOOKMARKS_BY_KIND[this.kind] || [];
    return defs.map((d) => ({
      id: d.id,
      group: d.group,
      label: d.label,
      description: d.description,
      run: () => d.run({ hive: this.hive, artifactId: this.id, nodeId: (k) => this.keyNodeId(k) }),
    }));
  }

  search(query: string, limit: number): SearchHit[] {
    const q = query.toLowerCase();
    const hits: SearchHit[] = [];
    const stack: RegKey[] = [this.hive.root()];
    const seen = new Set<number>();
    while (stack.length && hits.length < limit) {
      const k = stack.pop()!;
      if (seen.has(k.offset)) continue;
      seen.add(k.offset);
      const nodeId = this.keyNodeId(k);
      if (k.name.toLowerCase().includes(q)) hits.push({ goto: { artifactId: this.id, nodeId }, where: k.path || '(root)', match: 'Key name' });
      for (const v of k.values()) {
        if (hits.length >= limit) break;
        if (v.name.toLowerCase().includes(q)) {
          hits.push({ goto: { artifactId: this.id, nodeId, rowKey: v.name }, where: `${k.path}\\${v.name || '(default)'}`, match: 'Value name' });
          continue;
        }
        if (v.size > 0 && v.size < 65536 && (v.type === 1 || v.type === 2 || v.type === 7)) {
          const d = decodeValue(v.type, v.data()).full;
          if (d.toLowerCase().includes(q)) {
            hits.push({ goto: { artifactId: this.id, nodeId, rowKey: v.name }, where: `${k.path}\\${v.name || '(default)'}`, match: d.length > 120 ? d.slice(0, 120) + '…' : d });
          }
        }
      }
      const subs = k.subkeys();
      for (let i = subs.length - 1; i >= 0; i--) stack.push(subs[i]);
    }
    return hits;
  }

  status(): StatusItem[] {
    const raw = this.viewsById.get('raw')!.hive.base;
    const items: StatusItem[] = [{ label: `${this.kind === 'OTHER' ? 'Registry hive' : this.kind} · regf v${raw.major}.${raw.minor}` }];
    if (raw.dirty) {
      if (this.recovery?.applied) {
        items.push({
          label: this.activeView === 'applied'
            ? `Dirty hive: logs applied in memory (${this.recovery.logsUsed.join(', ')})`
            : 'Dirty hive: showing raw file without logs',
          tone: this.activeView === 'applied' ? 'ok' : 'warn',
        });
      } else if (this.recovery) {
        items.push({ label: `Dirty hive: ${this.recovery.messages[this.recovery.messages.length - 1] || 'logs could not be applied'}`, tone: 'warn' });
      } else {
        items.push({ label: 'Dirty hive: no transaction logs supplied', tone: 'warn' });
      }
    } else {
      items.push({ label: 'Hive is clean', tone: 'ok' });
    }
    if (this.hive.warnings.length) items.push({ label: `${this.hive.warnings.length} parser warnings`, tone: 'warn' });
    return items;
  }

  /** Extra facts for the hive summary. */
  info(): [string, string][] {
    const b = this.viewsById.get('raw')!.hive.base;
    const out: [string, string][] = [
      ['Hive type', this.kind],
      ['Embedded file name', b.fileName],
      ['Last written (UTC)', filetimeToString(b.lastWritten)],
      ['Sequence numbers', `${b.primarySeq} / ${b.secondarySeq}${b.dirty ? ' (dirty)' : ''}`],
      ['Format version', `${b.major}.${b.minor}`],
      ['Hive bins size', `${b.hbinsSize} bytes`],
      ['Base block checksum', b.checksumOk ? 'valid' : `INVALID (stored ${hex32(b.checksumStored)}, computed ${hex32(b.checksumCalc)})`],
    ];
    if (this.recovery) for (const m of this.recovery.messages) out.push(['Transaction logs', m]);
    if (this.recovery) for (const r of this.recovery.reports) out.push([r.name, `${r.format} format · ${r.note}`]);
    return out;
  }
}

export const registryPlugin: ArtifactPlugin = {
  id: 'registry',
  name: 'Windows Registry',
  description: 'Registry hives (SAM, SYSTEM, SOFTWARE, NTUSER.DAT and others) with transaction logs.',

  async claim(files: EvidenceFile[]): Promise<Claim[]> {
    const hives: EvidenceFile[] = [];
    const logs: EvidenceFile[] = [];
    for (const f of files) {
      if (f.size < 512) continue;
      const head = await f.peek(512);
      if (String.fromCharCode(head[0], head[1], head[2], head[3]) !== 'regf') continue;
      if (LOG_RE.test(f.name)) logs.push(f);
      else {
        const fileType = new DataView(head.buffer, head.byteOffset, 512).getUint32(0x1c, true);
        if (fileType === 0) hives.push(f);
        else logs.push(f);
      }
    }
    return hives.map((h) => {
      const related = logs.filter((l) => {
        const m = LOG_RE.exec(l.name);
        return !!m && m[1].toLowerCase() === h.name.toLowerCase() && dirOf(l.path) === dirOf(h.path);
      });
      return { pluginId: 'registry', primary: h, related, kind: 'Registry hive' };
    });
  },

  async open(claim: Claim, ctx: PluginContext): Promise<OpenedArtifact> {
    const bytes = await claim.primary.read();
    const sources: SourceRecord[] = [{ file: claim.primary, role: 'Hive', sha256AtLoad: await ctx.hash(bytes) }];
    const raw = new Hive(bytes);
    const logInputs = [];
    for (const l of claim.related) {
      const lb = await l.read();
      sources.push({ file: l, role: 'Transaction log', sha256AtLoad: await ctx.hash(lb) });
      logInputs.push({ name: l.name, bytes: lb });
    }
    let recovery: RecoveryResult | undefined;
    let applied: Hive | undefined;
    if (logInputs.length) {
      recovery = applyTransactionLogs(bytes, logInputs);
      if (recovery.applied && recovery.bytes) applied = new Hive(recovery.bytes);
    }
    const kind = detectHiveKind(claim.primary.name, raw);
    return new RegistryArtifact(ctx.newId('hive'), claim.primary, sources, raw, kind, recovery, applied);
  },
};

export type { RegistryArtifact };
