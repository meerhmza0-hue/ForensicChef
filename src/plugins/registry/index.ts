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
import { SYSTEM_BOOKMARKS_2 } from './bookmarks/system2';
import { SOFTWARE_BOOKMARKS } from './bookmarks/software';
import { SOFTWARE_BOOKMARKS_2 } from './bookmarks/software2';
import { NTUSER_BOOKMARKS_2 } from './bookmarks/ntuser2';
import { SAM_BOOKMARKS } from './bookmarks/sam';
import { NTUSER_PERSISTENCE, SOFTWARE_PERSISTENCE, SYSTEM_PERSISTENCE } from './bookmarks/persistence';
import { NTUSER_ACTIVITY, SOFTWARE_ACTIVITY } from './bookmarks/activity';
import { NTUSER_CHECKS, SAM_CHECKS, SOFTWARE_CHECKS, SYSTEM_CHECKS } from './bookmarks/checks';

const LOG_RE = /^(.*)\.(log|log1|log2)$/i;
const SAV_RE = /^(.*)\.sav$/i;

const VIEW_LABELS: Record<string, string> = {
  applied: 'Current, logs applied',
  raw: 'Current, raw file',
  sav: 'Setup backup (.SAV)',
};

const BOOKMARKS_BY_KIND: Partial<Record<HiveKind, BookmarkDef[]>> = {
  NTUSER: [...NTUSER_BOOKMARKS, ...NTUSER_BOOKMARKS_2, ...NTUSER_PERSISTENCE, ...NTUSER_ACTIVITY, ...NTUSER_CHECKS],
  SYSTEM: [...SYSTEM_BOOKMARKS, ...SYSTEM_BOOKMARKS_2, ...SYSTEM_PERSISTENCE, ...SYSTEM_CHECKS],
  SOFTWARE: [...SOFTWARE_BOOKMARKS, ...SOFTWARE_BOOKMARKS_2, ...SOFTWARE_PERSISTENCE, ...SOFTWARE_ACTIVITY, ...SOFTWARE_CHECKS],
  SAM: [...SAM_BOOKMARKS, ...SAM_CHECKS],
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
  const slack = v.slack();
  if (slack.length) details.push(['Slack', `${slack.length} bytes after the data in its cell (not part of the value; shown in the hex pane)`]);
  return {
    key: v.name,
    cells: { name: v.name || '(default)', type: typeName(v.type), data: dec.display, size: String(v.size) },
    bytes: data,
    slack: slack.length ? slack : undefined,
    details,
    tone: v.deleted ? 'deleted' : v.dataNote ? 'warn' : undefined,
  };
}

function keyTable(k: RegKey, title?: string): ResultTable {
  const notes: string[] = [];
  if (k.deleted) notes.push('This key was recovered from unallocated space. Its values may be partly overwritten.');
  const cls = k.className;
  const sub = [
    k.path ? k.path : `(root) · stored root key name "${k.name}"`,
    `last write ${filetimeToString(k.lastWritten) || '(none)'} UTC`,
    `${k.subkeyCount} subkeys`,
    `${k.valueCount} values`,
    cls ? `class "${cls}"` : '',
    `cell ${hex32(k.offset)}`,
  ].filter(Boolean);
  return { title: title || k.name, subtitle: sub.join(' · '), columns: VALUE_COLUMNS, rows: k.values().map(valueRow), notes };
}

interface HiveView {
  id: 'applied' | 'raw' | 'sav';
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

  /** true when only a .SAV backup was loaded, with no current hive. */
  savOnly: boolean;

  constructor(
    id: string, file: EvidenceFile, sources: SourceRecord[], kind: HiveKind,
    hives: { raw?: Hive; applied?: Hive; sav?: Hive }, recovery?: RecoveryResult,
  ) {
    this.id = id;
    this.savOnly = !hives.raw;
    this.title = this.savOnly ? `${file.name} (setup backup)` : file.name;
    this.subtitle = file.path;
    this.sources = sources;
    this.kind = kind;
    this.recovery = recovery;
    for (const vid of ['applied', 'raw', 'sav'] as const) {
      const hv = hives[vid];
      if (hv) this.viewsById.set(vid, { id: vid, label: VIEW_LABELS[vid], hive: hv });
    }
    const ids = [...this.viewsById.keys()];
    if (ids.length > 1) this.views = ids.map((v) => ({ id: v, label: VIEW_LABELS[v] }));
    this.activeView = ids[0];
  }

  /** Base block of the current hive (or of the .SAV when that is all we have). */
  private get mainBase() {
    return (this.viewsById.get('raw') || this.viewsById.get('sav')!).hive.base;
  }

  /** Name shown for the root key, e.g. "SOFTWARE" (Windows stores e.g. "CMI-CreateHive{GUID}"). */
  get hiveLabel(): string {
    return this.subtitleName.replace(SAV_RE, '$1');
  }

  private get subtitleName(): string {
    const parts = this.subtitle.split(/[\\/]/);
    return parts[parts.length - 1];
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
      label: k.isRoot ? `${this.hiveLabel} (root)` : k.name,
      hint: filetimeToString(k.lastWritten),
      tone: k.deleted ? 'deleted' : undefined,
      hasChildren: !k.deleted && k.subkeyCount > 0,
      children: () => (k.deleted ? [] : k.subkeys().map((s) => this.keyNode(s))),
      table: () => keyTable(k, k.isRoot ? `${this.hiveLabel} (root)` : k.deleted ? k.path : undefined),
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
      section: d.section,
      label: d.label,
      description: d.description,
      run: () => d.run({ hive: this.hive, artifactId: this.id, nodeId: (k) => this.keyNodeId(k) }),
    }));
  }

  search(query: string, limit: number, scope: 'all' | 'keys' | 'names' | 'data' = 'all'): SearchHit[] {
    const q = query.toLowerCase();
    const keys = scope === 'all' || scope === 'keys';
    const names = scope === 'all' || scope === 'names';
    const data = scope === 'all' || scope === 'data';
    const hits: SearchHit[] = [];
    const stack: RegKey[] = [this.hive.root()];
    const seen = new Set<number>();
    while (stack.length && hits.length < limit) {
      const k = stack.pop()!;
      if (seen.has(k.offset)) continue;
      seen.add(k.offset);
      const nodeId = this.keyNodeId(k);
      if (keys && k.name.toLowerCase().includes(q)) hits.push({ goto: { artifactId: this.id, nodeId }, where: k.path || '(root)', match: 'Key name' });
      for (const v of names || data ? k.values() : []) {
        if (hits.length >= limit) break;
        if (names && v.name.toLowerCase().includes(q)) {
          hits.push({ goto: { artifactId: this.id, nodeId, rowKey: v.name }, where: `${k.path}\\${v.name || '(default)'}`, match: 'Value name' });
          continue;
        }
        if (data && v.size > 0 && v.size < 65536 && (v.type === 1 || v.type === 2 || v.type === 7)) {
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
    const raw = this.mainBase;
    const items: StatusItem[] = [{ label: `${this.kind === 'OTHER' ? 'Registry hive' : this.kind} · regf v${raw.major}.${raw.minor}` }];
    if (this.activeView === 'sav') {
      const sb = this.viewsById.get('sav')!.hive.base;
      items.push({
        label: `Showing setup backup (.SAV), last written ${filetimeToString(sb.lastWritten).slice(0, 19)} UTC: an older copy, not the current state`,
        tone: 'warn',
      });
    } else if (raw.dirty) {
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
    const b = this.mainBase;
    const out: [string, string][] = [
      ['Hive type', this.kind + (this.savOnly ? ' (setup backup only)' : '')],
      ['Embedded file name', b.fileName],
      ['Last written (UTC)', filetimeToString(b.lastWritten)],
      ['Sequence numbers', `${b.primarySeq} / ${b.secondarySeq}${b.dirty ? ' (dirty)' : ''}`],
      ['Format version', `${b.major}.${b.minor}`],
      ['Hive bins size', `${b.hbinsSize} bytes`],
      ['Base block checksum', b.checksumOk ? 'valid' : `INVALID (stored ${hex32(b.checksumStored)}, computed ${hex32(b.checksumCalc)})`],
    ];
    const sav = this.viewsById.get('sav');
    if (sav && !this.savOnly) {
      out.push(['Setup backup (.SAV)', `Last written ${filetimeToString(sav.hive.base.lastWritten)} UTC. A copy Windows made during setup or an upgrade; shown separately, never merged.`]);
    }
    if (this.recovery) for (const m of this.recovery.messages) out.push(['Transaction logs', m]);
    if (this.recovery) for (const r of this.recovery.reports) out.push([r.name, `${r.format} format · ${r.note}`]);
    return out;
  }
}

export const registryPlugin: ArtifactPlugin = {
  id: 'registry',
  name: 'Windows Registry',
  description: 'Registry hives (SAM, SYSTEM, SOFTWARE, NTUSER.DAT and others) with transaction logs.',
  route: 'registry',
  card: {
    title: 'Registry',
    summary: 'Browse SAM, SYSTEM, SOFTWARE and NTUSER hives with transaction logs applied in memory, deleted entries and quick-check bookmarks.',
    icon: ['M4 4h6v6H4z', 'M14 4h6v6h-6z', 'M4 14h6v6H4z', 'M17 14v6', 'M14 17h6'],
    tone: 'blue',
    accepts: ['SAM', 'SYSTEM', 'SOFTWARE', 'NTUSER.DAT', '.LOG1 / .LOG2'],
  },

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
    // Group by folder + hive name: SOFTWARE, SOFTWARE.SAV and SOFTWARE.LOG1/2 form one entry.
    const groupKey = (f: EvidenceFile, base: string) => `${dirOf(f.path)}|${base.toLowerCase()}`;
    const groups = new Map<string, { main?: EvidenceFile; sav?: EvidenceFile }>();
    for (const h of hives) {
      const sav = SAV_RE.exec(h.name);
      const key = groupKey(h, sav ? sav[1] : h.name);
      const g = groups.get(key) || {};
      if (sav) g.sav = h;
      else g.main = h;
      groups.set(key, g);
    }
    const claims: Claim[] = [];
    for (const g of groups.values()) {
      const primary = (g.main || g.sav)!;
      const related = logs.filter((l) => {
        const m = LOG_RE.exec(l.name);
        return !!m && m[1].toLowerCase() === primary.name.toLowerCase() && dirOf(l.path) === dirOf(primary.path);
      });
      if (g.main && g.sav) related.push(g.sav);
      claims.push({ pluginId: 'registry', primary, related, kind: 'Registry hive' });
    }
    return claims;
  },

  async open(claim: Claim, ctx: PluginContext): Promise<OpenedArtifact> {
    const bytes = await claim.primary.read();
    const primaryIsSav = SAV_RE.test(claim.primary.name);
    const sources: SourceRecord[] = [
      { file: claim.primary, role: primaryIsSav ? 'Setup backup (.SAV)' : 'Hive', sha256AtLoad: await ctx.hash(bytes) },
    ];
    const first = new Hive(bytes);
    let sav: Hive | undefined = primaryIsSav ? first : undefined;
    const raw = primaryIsSav ? undefined : first;
    const logInputs = [];
    for (const l of claim.related) {
      const lb = await l.read();
      if (SAV_RE.test(l.name)) {
        sources.push({ file: l, role: 'Setup backup (.SAV)', sha256AtLoad: await ctx.hash(lb) });
        sav = new Hive(lb);
        continue;
      }
      sources.push({ file: l, role: 'Transaction log', sha256AtLoad: await ctx.hash(lb) });
      logInputs.push({ name: l.name, bytes: lb });
    }
    let recovery: RecoveryResult | undefined;
    let applied: Hive | undefined;
    if (logInputs.length) {
      recovery = applyTransactionLogs(bytes, logInputs);
      if (recovery.applied && recovery.bytes) applied = new Hive(recovery.bytes);
    }
    const kind = detectHiveKind(claim.primary.name.replace(SAV_RE, '$1'), first);
    return new RegistryArtifact(ctx.newId('hive'), claim.primary, sources, kind, { applied, raw, sav }, recovery);
  },
};

export type { RegistryArtifact };
