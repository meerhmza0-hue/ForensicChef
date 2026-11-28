/**
 * SRUM (System Resource Usage Monitor) model built on the ESE reader.
 * Everything is read from the database as stored. Times are formatted from
 * their stored value and never shifted to another time zone.
 */
import { ColType, EseDb, type EseColumn, type EseRecord, type EseTable, type EseValue } from '../../core/ese/ese';
import { filetimeToString } from '../../core/time';
import { hex, utf16z } from '../../core/bytes';
import { ID_TYPES, IF_TYPES, knownTable, type ColumnFormat, type KnownTable } from './tables';

export interface SrumId {
  index: number;
  type: number;
  typeName: string;
  /** Text for programs, services and packages; SID string for users. */
  text: string;
  /** Short display name (file name of a path). */
  short: string;
  raw: Uint8Array | null;
  /**
   * Parts of an id text shaped "!!name!yyyy/mm/dd:hh:mm:ss!hash!rest", split
   * the way SrumECmd does (ExeInfo, ExeTimestamp, ExeInfoDescription).
   */
  exe?: ExeParts;
}

export interface ExeParts {
  name: string;
  /** "yyyy-mm-dd hh:mm:ss" when the stored date part parses, else the date part as stored. */
  timestamp: string;
  description: string;
}

/** Split "!!name!date!hash!rest" ids; undefined for any other shape. */
export function splitExeInfo(text: string): ExeParts | undefined {
  if (!text.startsWith('!!')) return undefined;
  const parts = text.slice(2).split('!');
  if (parts.length < 2 || !parts[0]) return undefined;
  const d = /^(\d{4})\/(\d{2})\/(\d{2}):(\d{2}):(\d{2}):(\d{2})$/.exec(parts[1] ?? '');
  return {
    name: parts[0],
    timestamp: d ? `${d[1]}-${d[2]}-${d[3]} ${d[4]}:${d[5]}:${d[6]}` : parts[1] ?? '',
    description: parts.slice(3).join('!'),
  };
}

export interface SrumColumn {
  key: string;
  label: string;
  ese: EseColumn;
  format: ColumnFormat | 'ole' | 'text' | 'auto';
  mono?: boolean;
}

export interface SrumRow {
  /** Stable key: table index + record position. */
  key: string;
  table: SrumTable;
  rec: EseRecord;
  appId: number;
  userId: number;
  /** TimeStamp as stored (OLE days), NaN when missing. */
  ts: number;
  deleted: boolean;
  cellsCache?: Record<string, string>;
}

export class SrumTable {
  readonly rows: SrumRow[] = [];
  readonly deletedRows: SrumRow[] = [];
  readonly columns: SrumColumn[];
  readonly byApp = new Map<number, SrumRow[]>();
  readonly byUser = new Map<number, SrumRow[]>();
  readonly name: string;
  readonly known?: KnownTable;

  constructor(readonly model: SrumModel, readonly index: number, readonly ese: EseTable) {
    this.known = knownTable(ese.name);
    this.name = this.known?.name ?? ese.name;
    this.columns = ese.columns.map((c) => {
      const f = this.known?.formats?.[c.name];
      const format: SrumColumn['format'] = f ?? (c.type === ColType.DateTime ? 'ole' : c.type === ColType.Text || c.type === ColType.LongText ? 'text' : 'auto');
      let label = this.known?.labels?.[c.name] ?? c.name;
      if (format === 'ole' && !/\(/.test(label)) label += ' (UTC)';
      return { key: c.name, label, ese: c, format, mono: format === 'hex' || format === 'ole' || format === 'filetime' };
    });
  }

  loadSync() {
    for (const add of this.adders()) add();
  }

  /** Read all rows, calling `tick` with the running count every 1,024 records. */
  async load(tick?: (n: number) => void | Promise<void>) {
    let n = 0;
    for (const add of this.adders()) {
      add();
      if (tick && (++n & 1023) === 0) await tick(n);
    }
  }

  /** One step per record (live, then deleted); each step files the row by app, user and time. */
  private *adders(): Generator<() => void> {
    const appCol = this.ese.column('AppId');
    const userCol = this.ese.column('UserId');
    const tsCol = this.ese.column('TimeStamp');
    let i = 0;
    const add = (rec: EseRecord, deleted: boolean) => {
      const appId = appCol ? num(rec.get(appCol.id)) : NaN;
      const userId = userCol ? num(rec.get(userCol.id)) : NaN;
      const tsv = tsCol ? rec.get(tsCol.id) : null;
      const row: SrumRow = { key: `${this.index}:${deleted ? 'd' : ''}${i++}`, table: this, rec, appId, userId, ts: typeof tsv === 'number' ? tsv : NaN, deleted };
      if (deleted) {
        this.deletedRows.push(row);
        return;
      }
      this.rows.push(row);
      if (!Number.isNaN(appId)) push(this.byApp, appId, row);
      if (!Number.isNaN(userId)) push(this.byUser, userId, row);
    };
    for (const r of this.ese.records()) yield () => add(r, false);
    for (const r of this.ese.deletedRecords()) yield () => add(r, true);
  }

  get linksApps(): boolean {
    return !!this.ese.column('AppId');
  }

  private exeCache?: { ts: boolean; desc: boolean };
  /** Whether any row's app id carries a date part / a description part (for showing those columns). */
  get exeColumns(): { ts: boolean; desc: boolean } {
    if (this.exeCache) return this.exeCache;
    let ts = false;
    let desc = false;
    for (const id of this.byApp.keys()) {
      const e = this.model.ids.get(id)?.exe;
      if (e?.timestamp) ts = true;
      if (e?.description) desc = true;
    }
    return (this.exeCache = { ts, desc });
  }

  cells(row: SrumRow): Record<string, string> {
    if (row.cellsCache) return row.cellsCache;
    const out: Record<string, string> = {};
    for (const c of this.columns) out[c.key] = formatValue(c, row.rec.get(c.ese.id));
    if (this.linksApps) {
      out['@app'] = this.model.appLabel(row.appId);
      const exe = this.model.ids.get(row.appId)?.exe;
      out['@appts'] = exe?.timestamp ?? '';
      out['@appdesc'] = exe?.description ?? '';
      out['@user'] = this.model.userLabel(row.userId);
    }
    row.cellsCache = out;
    return out;
  }
}

function push<K, V>(m: Map<K, V[]>, k: K, v: V) {
  const a = m.get(k);
  if (a) a.push(v);
  else m.set(k, [v]);
}

function num(v: EseValue): number {
  if (typeof v === 'number') return v;
  if (typeof v === 'bigint') return Number(v);
  return NaN;
}

/** OLE automation date (days since 1899-12-30) as stored, no zone shift. */
export function oleToString(days: number): string {
  if (!Number.isFinite(days) || days === 0) return '';
  const ms = Math.round(days * 86400000);
  const d = new Date(Date.UTC(1899, 11, 30) + ms);
  if (Number.isNaN(d.getTime())) return '';
  const iso = d.toISOString();
  const frac = iso.slice(20, 23);
  return iso.slice(0, 10) + ' ' + iso.slice(11, 19) + (frac !== '000' ? '.' + frac : '');
}

export function formatValue(c: SrumColumn, v: EseValue): string {
  if (v === null || v === undefined) return '';
  switch (c.format) {
    case 'ole':
      return typeof v === 'number' ? oleToString(v) : '';
    case 'filetime':
      return typeof v === 'bigint' ? filetimeToString(BigInt.asUintN(64, v)) : '';
    case 'luid': {
      if (typeof v !== 'bigint') return String(v);
      const u = BigInt.asUintN(64, v);
      // A zero LUID names no interface, so it gets no type label.
      if (u === 0n) return '0';
      const ifType = Number(u >> 48n);
      return `${u} (${IF_TYPES[ifType] ?? `interface type ${ifType}`})`;
    }
    case 'hex':
      return v instanceof Uint8Array ? hex(v, 512) : String(v);
    case 'text':
      return typeof v === 'string' ? cleanText(v) : '';
    default:
      if (v instanceof Uint8Array) return hex(v, 512);
      if (typeof v === 'boolean') return v ? 'True' : 'False';
      if (typeof v === 'number' && c.ese.type === ColType.DateTime) return oleToString(v);
      return String(v);
  }
}

/**
 * Text columns declared as code page 1252 sometimes hold UTF-16 (every
 * second byte zero). Show the UTF-16 reading then; trailing NULs dropped.
 */
function cleanText(s: string): string {
  if (s.length >= 4 && s.length % 2 === 0) {
    let wide = true;
    for (let i = 1; i < s.length; i += 2) if (s.charCodeAt(i) !== 0) { wide = false; break; }
    if (wide) {
      let o = '';
      for (let i = 0; i < s.length; i += 2) o += s[i];
      s = o;
    }
  }
  return s.replace(/\u0000+$/, '');
}

export function sidToString(b: Uint8Array): string {
  if (b.length < 8) return '';
  const rev = b[0];
  const n = b[1];
  let auth = 0;
  for (let i = 2; i < 8; i++) auth = auth * 256 + b[i];
  const parts = [`S-${rev}-${auth}`];
  for (let i = 0; i < n && 8 + i * 4 + 4 <= b.length; i++) {
    const o = 8 + i * 4;
    parts.push(String((b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0));
  }
  return parts.join('-');
}

/** Names Windows gives to well-known SIDs. */
export function wellKnownSid(sid: string): string {
  const fixed: Record<string, string> = {
    'S-1-5-18': 'SYSTEM',
    'S-1-5-19': 'LOCAL SERVICE',
    'S-1-5-20': 'NETWORK SERVICE',
  };
  if (fixed[sid]) return fixed[sid];
  let m = /^S-1-5-90-0-(\d+)$/.exec(sid);
  if (m) return `Window Manager (DWM-${m[1]})`;
  m = /^S-1-5-96-0-(\d+)$/.exec(sid);
  if (m) return `Font Driver Host (UMFD-${m[1]})`;
  if (/^S-1-5-5-\d+-\d+$/.test(sid)) return 'Logon session';
  if (/^S-1-5-83-1-/.test(sid)) return 'Hyper-V virtual machine';
  if (/^S-1-5-21-.*-500$/.test(sid)) return 'Built-in Administrator (RID 500)';
  if (/^S-1-5-21-.*-501$/.test(sid)) return 'Built-in Guest (RID 501)';
  return '';
}

export interface AppSummary {
  id: number;
  info: SrumId | undefined;
  label: string;
  rows: number;
  sent: number;
  received: number;
  inFocusS: number;
  first: number;
  last: number;
  perTable: Map<SrumTable, number>;
}

export interface Pairing {
  /** SID to profile path, from SOFTWARE ProfileList. */
  profiles: Map<string, string>;
  /** SRUM table GUID to extension DLL / name, from SOFTWARE SRUM\Extensions. */
  extensions: Map<string, string>;
  /** How many SIDs seen in SRUM were found in ProfileList. */
  matchedSids: number;
  fileName: string;
}

export class SrumModel {
  readonly db: EseDb;
  readonly ids = new Map<number, SrumId>();
  readonly tables: SrumTable[] = [];
  readonly idMapTable?: EseTable;
  private appCache?: AppSummary[];
  pairing?: Pairing;

  /** Read the whole database at once (tests and tools). The page uses `open`. */
  constructor(bytes: Uint8Array, deferTables = false) {
    this.db = new EseDb(bytes);
    this.idMapTable = this.db.table('SruDbIdMapTable');
    if (!this.idMapTable) throw new Error('Not a SRUM database: SruDbIdMapTable is missing');
    this.loadIds();
    if (!deferTables) for (const st of this.dataTables()) { st.loadSync(); this.tables.push(st); }
  }

  /**
   * Read the database table by table, reporting progress and pausing now and
   * then so the page can repaint. `progress` gets a step text and a 0..1
   * fraction of the tables read.
   */
  static async open(bytes: Uint8Array, progress?: (msg: string, fraction: number) => void | Promise<void>): Promise<SrumModel> {
    await progress?.('Reading ESE catalog and SruDbIdMapTable…', 0);
    const m = new SrumModel(bytes, true);
    const list = m.dataTables();
    for (let k = 0; k < list.length; k++) {
      const st = list[k];
      const label = `Parsing ${st.name} (table ${k + 1} of ${list.length})`;
      await progress?.(`${label}…`, k / list.length);
      let last = performance.now();
      await st.load(async (n) => {
        const now = performance.now();
        if (now - last < 80) return;
        last = now;
        await progress?.(`${label}: ${n.toLocaleString('en-US')} records…`, k / list.length);
      });
      m.tables.push(st);
    }
    await progress?.('Building app and user summaries…', 1);
    m.apps();
    return m;
  }

  private dataTables(): SrumTable[] {
    const out: SrumTable[] = [];
    let i = 0;
    for (const t of this.db.tables()) {
      if (t.name.startsWith('MSys') || t.name === 'SruDbIdMapTable' || t.name === 'SruDbCheckpointTable') continue;
      out.push(new SrumTable(this, i++, t));
    }
    return out;
  }

  private loadIds() {
    const t = this.idMapTable!;
    const cType = t.column('IdType');
    const cIndex = t.column('IdIndex');
    const cBlob = t.column('IdBlob');
    if (!cType || !cIndex || !cBlob) return;
    for (const r of t.records()) {
      const type = num(r.get(cType.id));
      const index = num(r.get(cIndex.id));
      const raw = r.raw(cBlob.id);
      let text = '';
      if (raw) text = type === 3 ? sidToString(raw) : utf16z(raw);
      this.ids.set(index, { index, type, typeName: ID_TYPES[type] ?? `Type ${type}`, text, short: shortName(text, type), raw, exe: type === 3 ? undefined : splitExeInfo(text) });
    }
  }

  appLabel(id: number): string {
    if (Number.isNaN(id)) return '';
    const x = this.ids.get(id);
    return x ? x.exe?.name ?? x.text : `(id ${id} not in id map)`;
  }

  userSid(id: number): string {
    const x = this.ids.get(id);
    return x && x.type === 3 ? x.text : '';
  }

  userName(sid: string): string {
    const wk = wellKnownSid(sid);
    if (wk) return wk;
    const p = this.pairing?.profiles.get(sid);
    if (p) return p.split('\\').pop() || p;
    return '';
  }

  userLabel(id: number): string {
    if (Number.isNaN(id)) return '';
    const sid = this.userSid(id);
    if (!sid) return this.appLabel(id);
    const n = this.userName(sid);
    return n ? `${sid} (${n})` : sid;
  }

  tableName(t: SrumTable): string {
    return t.name;
  }

  /** One summary per app or service that appears in any table. */
  apps(): AppSummary[] {
    if (this.appCache) return this.appCache;
    const map = new Map<number, AppSummary>();
    for (const t of this.tables) {
      if (!t.linksApps) continue;
      const cSent = t.ese.column('BytesSent');
      const cRecv = t.ese.column('BytesRecvd');
      const cFocus = t.ese.column('InFocusS');
      for (const [appId, rows] of t.byApp) {
        let a = map.get(appId);
        if (!a) {
          const info = this.ids.get(appId);
          a = { id: appId, info, label: info?.short || this.appLabel(appId), rows: 0, sent: 0, received: 0, inFocusS: 0, first: Infinity, last: -Infinity, perTable: new Map() };
          map.set(appId, a);
        }
        a.rows += rows.length;
        a.perTable.set(t, rows.length);
        for (const r of rows) {
          if (cSent) a.sent += num(r.rec.get(cSent.id)) || 0;
          if (cRecv) a.received += num(r.rec.get(cRecv.id)) || 0;
          if (cFocus) a.inFocusS += num(r.rec.get(cFocus.id)) || 0;
          if (!Number.isNaN(r.ts)) {
            if (r.ts < a.first) a.first = r.ts;
            if (r.ts > a.last) a.last = r.ts;
          }
        }
      }
    }
    this.appCache = [...map.values()];
    return this.appCache;
  }

  /** User ids that appear in any table, with row counts. */
  users(): { id: number; rows: number; apps: Set<number>; first: number; last: number }[] {
    const map = new Map<number, { id: number; rows: number; apps: Set<number>; first: number; last: number }>();
    for (const t of this.tables) {
      for (const [uid, rows] of t.byUser) {
        let u = map.get(uid);
        if (!u) map.set(uid, (u = { id: uid, rows: 0, apps: new Set(), first: Infinity, last: -Infinity }));
        u.rows += rows.length;
        for (const r of rows) {
          if (!Number.isNaN(r.appId)) u.apps.add(r.appId);
          if (!Number.isNaN(r.ts)) {
            if (r.ts < u.first) u.first = r.ts;
            if (r.ts > u.last) u.last = r.ts;
          }
        }
      }
    }
    return [...map.values()].sort((a, b) => b.rows - a.rows);
  }

  /** Earliest and latest TimeStamp across all tables (as stored). */
  range(): [number, number] {
    let lo = Infinity;
    let hi = -Infinity;
    for (const t of this.tables) for (const r of t.rows) if (!Number.isNaN(r.ts)) { if (r.ts < lo) lo = r.ts; if (r.ts > hi) hi = r.ts; }
    return [lo, hi];
  }

  /** Apply names from a SOFTWARE hive (see software.ts). */
  setPairing(p: Pairing | undefined) {
    this.pairing = p;
    for (const t of this.tables) for (const r of t.rows) r.cellsCache = undefined;
    this.appCache = undefined;
  }

  /** SIDs referenced by rows (for pairing checks). */
  sidsSeen(): Set<string> {
    const out = new Set<string>();
    for (const t of this.tables) for (const uid of t.byUser.keys()) { const s = this.userSid(uid); if (s) out.add(s); }
    return out;
  }
}

function shortName(text: string, type: number): string {
  if (type === 3 || !text) return text;
  const bang = /^!!([^!]+)!/.exec(text);
  if (bang) return bang[1];
  const parts = text.split('\\');
  return parts[parts.length - 1] || text;
}
