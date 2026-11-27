import type { ArtifactPlugin, Column, EvidenceFile, ResultTable, Row } from '../core/plugin';
import { context, fromFile, loadEvidence, verifySources } from '../core/loader';
import { clear, h, icon, pathIcon } from './dom';
import { brandLink, networkBlocked } from './chrome';
import { themeToggle } from './theme';
import { hasValues, splitTz, tablesZones, tzBanner, tzChip, tzLabel } from './tz';
import { hexDump } from './hexdump';
import { attachSoftware, sortFiles, SrumArtifact } from '../plugins/srum';
import { oleToString, type AppSummary, type SrumRow, type SrumTable } from '../plugins/srum/model';
import { KNOWN_TABLES } from '../plugins/srum/tables';
import { hex } from '../core/bytes';

/**
 * SRUM tool page, layout "By app": a searchable list of every app and
 * service SRUM recorded on the left; picking one shows all its rows across
 * the SRUM tables in tabs. Bookmarks open whole tables and summaries.
 */

const PAGE = 500;
const APP_LIST_STEP = 200;

type View =
  | { kind: 'welcome' }
  | { kind: 'app'; appId: number; tab: number }
  | { kind: 'bookmark'; id: string };

type SortKey = 'received' | 'sent' | 'rows' | 'last' | 'name';

interface BookmarkDef {
  id: string;
  section: string;
  label: string;
  description: string;
  build(): ResultTable;
  /** Count shown next to the label. */
  count?(): number;
}

export class SrumApp {
  private life = new AbortController();
  private art?: SrumArtifact;
  private view: View = { kind: 'welcome' };
  private appSort: SortKey = 'received';
  private appQuery = '';
  private appLimit = APP_LIST_STEP;
  private filter = '';
  private userFilter = '';
  private sort: { key: string; dir: 1 | -1 } | null = null;
  private page = 0;
  private selectedRowKey?: string;
  private bookmarksOpen = false;
  private tableCache = new Map<string, ResultTable>();

  private side!: HTMLElement;
  private content!: HTMLElement;
  private statusBar!: HTMLElement;
  private overlay!: HTMLElement;
  private busy!: HTMLElement;
  private fileInput!: HTMLInputElement;
  private current?: ResultTable;

  constructor(private root: HTMLElement, private plugin: ArtifactPlugin) {
    this.build();
    this.render();
  }

  hasEvidence(): boolean {
    return !!this.art;
  }

  destroy() {
    this.life.abort();
    this.art = undefined;
    this.tableCache.clear();
    this.current = undefined;
  }

  // ---------- layout ----------

  private build() {
    this.fileInput = h('input', { type: 'file', multiple: true, class: 'hidden', 'aria-hidden': 'true', tabindex: '-1' });
    this.fileInput.addEventListener('change', async () => {
      const list = this.fileInput.files;
      if (list && list.length) await this.open(Array.from(list).map((f) => fromFile(f)));
      this.fileInput.value = '';
    });
    const header = h(
      'header',
      { class: 'top' },
      brandLink(),
      h('nav', { class: 'crumb', 'aria-label': 'Breadcrumb' }, h('a', { href: '#/' }, 'All tools'), ' / ', h('span', { 'aria-current': 'page' }, this.plugin.card.title)),
      h('div', { class: 'grow' }),
      h('button', { type: 'button', class: 'btn', onclick: () => this.fileInput.click() }, icon('file'), 'Open files'),
      themeToggle(),
    );
    this.side = h('nav', { class: 'side srum-side', 'aria-label': 'Apps and bookmarks' });
    this.content = h('section', { class: 'content', 'aria-live': 'polite' });
    this.statusBar = h('footer', { class: 'status' });
    this.busy = h('div', { class: 'busy hidden', role: 'status' });
    this.overlay = h('div', { class: 'drop hidden' }, h('div', {}, 'Drop SRUDB.dat (and SOFTWARE, optional)'), h('small', {}, 'Files are read in this browser only'));
    this.root.append(header, h('main', { class: 'body' }, this.side, this.content), this.statusBar, this.overlay, this.busy, this.fileInput);

    let depth = 0;
    const signal = this.life.signal;
    window.addEventListener('dragenter', (e) => { e.preventDefault(); depth++; this.overlay.classList.remove('hidden'); }, { signal });
    window.addEventListener('dragleave', () => { depth = Math.max(0, depth - 1); if (!depth) this.overlay.classList.add('hidden'); }, { signal });
    window.addEventListener('dragover', (e) => e.preventDefault(), { signal });
    window.addEventListener('drop', (e) => {
      e.preventDefault();
      depth = 0;
      this.overlay.classList.add('hidden');
      const files = Array.from(e.dataTransfer?.files ?? []).map((f) => fromFile(f));
      if (files.length) void this.open(files);
    }, { signal });
  }

  private setBusy(msg: string) {
    this.busy.textContent = msg;
    this.busy.classList.toggle('hidden', !msg);
  }

  private toast(msg: string, tone: 'ok' | 'warn') {
    const t = h('div', { class: `toast ${tone}`, role: 'status' }, msg);
    this.root.append(t);
    setTimeout(() => t.remove(), 9000);
  }

  // ---------- loading ----------

  private async open(files: EvidenceFile[]) {
    this.setBusy(`Reading ${files.length} file${files.length === 1 ? '' : 's'}…`);
    // Let the busy note paint before the parse blocks the page.
    await new Promise((r) => setTimeout(r, 30));
    try {
      const { ese, software, other } = await sortFiles(files);
      const msgs: string[] = [];
      let tone: 'ok' | 'warn' = 'ok';
      if (ese.length) {
        const res = await loadEvidence([this.plugin], [ese[0], ...software], (m) => this.setBusy(m));
        if (this.life.signal.aborted) return;
        if (res.errors.length) {
          tone = 'warn';
          msgs.push(`Could not open ${res.errors.map((e) => `${e.file.name}: ${e.message}`).join('; ')}`);
        }
        const art = res.opened[0] as SrumArtifact | undefined;
        if (art) {
          this.art = art;
          this.tableCache.clear();
          this.view = { kind: 'bookmark', id: 'info' };
          this.resetTableState();
          msgs.push(`Opened ${art.title}: ${art.model.tables.reduce((n, t) => n + t.rows.length, 0).toLocaleString('en-US')} rows in ${art.model.tables.length} tables`);
          const p = art.model.pairing;
          if (p) {
            if (!p.matchedSids) tone = 'warn';
            msgs.push(p.matchedSids ? `SOFTWARE paired (${p.matchedSids} user SIDs matched)` : 'SOFTWARE hive did not match this SRUM database (no shared user SIDs), so no user names were added');
          }
        }
        if (ese.length > 1) msgs.push(`${ese.length - 1} more database file${ese.length > 2 ? 's' : ''} skipped: open one SRUM database at a time`);
      } else if (software.length) {
        if (!this.art) {
          tone = 'warn';
          msgs.push('Open SRUDB.dat first, or together with the SOFTWARE hive.');
        } else {
          this.setBusy('Reading SOFTWARE hive…');
          const m = await attachSoftware(this.art, software, context);
          await verifySources(this.art);
          this.tableCache.clear();
          if (/different computer/.test(m)) tone = 'warn';
          msgs.push(m);
        }
      }
      if (other.length) msgs.push(`${other.length} other file${other.length === 1 ? '' : 's'} skipped (not a SRUM database or SOFTWARE hive)`);
      if (!ese.length && !software.length) tone = 'warn';
      if (msgs.length) this.toast(msgs.join(' · '), tone);
    } catch (e) {
      this.toast(e instanceof Error ? e.message : String(e), 'warn');
    } finally {
      this.setBusy('');
      this.render();
    }
  }

  private resetTableState() {
    this.filter = '';
    this.userFilter = '';
    this.sort = null;
    this.page = 0;
    this.selectedRowKey = undefined;
  }

  // ---------- render ----------

  private render() {
    this.renderSide();
    this.renderContent();
    this.renderStatus();
  }

  private renderSide() {
    clear(this.side);
    const art = this.art;
    if (!art) {
      this.side.append(h('h2', {}, 'Apps and services'), h('p', { class: 'muted pad' }, 'Open SRUDB.dat to list every app and service it recorded.'));
      return;
    }
    // Bookmarks
    const head = h('button', {
      type: 'button',
      class: 'sec-head',
      'aria-expanded': String(this.bookmarksOpen),
      onclick: () => { this.bookmarksOpen = !this.bookmarksOpen; this.renderSide(); },
    }, h('span', { class: 'chev' }, icon('chevron')), icon('bookmark'), 'Bookmarks');
    this.side.append(head);
    if (this.bookmarksOpen) {
      const box = h('div', { class: 'bookmarks' });
      let section = '';
      let list: HTMLUListElement | undefined;
      for (const b of this.bookmarks()) {
        if (b.section !== section) {
          section = b.section;
          list = h('ul', { class: 'bm-list' });
          box.append(h('div', { class: 'bm-section' }, section), list);
        }
        const n = b.count?.();
        const active = this.view.kind === 'bookmark' && this.view.id === b.id;
        list!.append(h('li', {}, h('button', {
          type: 'button',
          class: `bm${active ? ' sel' : ''}`,
          title: b.description,
          onclick: () => this.showBookmark(b.id),
        }, h('span', {}, b.label), n !== undefined ? h('span', { class: 'n' }, n.toLocaleString('en-US')) : null)));
      }
      this.side.append(box);
    }

    // App list
    const apps = this.sortedApps();
    this.side.append(h('h2', {}, `Apps and services (${apps.length.toLocaleString('en-US')})`));
    const q = h('input', { type: 'search', class: 'filter app-q', placeholder: 'Search apps, services, paths', 'aria-label': 'Search apps', value: this.appQuery });
    q.addEventListener('input', () => {
      this.appQuery = q.value;
      this.appLimit = APP_LIST_STEP;
      this.renderAppList(list2);
    });
    const sortSel = h('select', { class: 'app-sort', 'aria-label': 'Sort apps by' });
    for (const [k, label] of [['received', 'Data received'], ['sent', 'Data sent'], ['rows', 'Number of rows'], ['last', 'Last seen'], ['name', 'Name']] as [SortKey, string][]) {
      const o = h('option', { value: k }, label);
      if (k === this.appSort) o.selected = true;
      sortSel.append(o);
    }
    sortSel.addEventListener('change', () => { this.appSort = sortSel.value as SortKey; this.renderAppList(list2); });
    this.side.append(h('div', { class: 'app-tools' }, q, h('label', { class: 'muted small' }, 'Sort ', sortSel)));
    const list2 = h('ul', { class: 'app-list' });
    this.side.append(list2);
    this.renderAppList(list2);
  }

  private sortedApps(): AppSummary[] {
    const apps = this.art ? this.art.model.apps().slice() : [];
    const by: Record<SortKey, (a: AppSummary, b: AppSummary) => number> = {
      received: (a, b) => b.received - a.received || b.rows - a.rows,
      sent: (a, b) => b.sent - a.sent || b.rows - a.rows,
      rows: (a, b) => b.rows - a.rows,
      last: (a, b) => b.last - a.last,
      name: (a, b) => a.label.localeCompare(b.label),
    };
    return apps.sort(by[this.appSort]);
  }

  private renderAppList(ul: HTMLUListElement) {
    clear(ul);
    const art = this.art;
    if (!art) return;
    const q = this.appQuery.trim().toLowerCase();
    const all = this.sortedApps().filter((a) => !q || a.label.toLowerCase().includes(q) || (a.info?.text ?? '').toLowerCase().includes(q) || String(a.id) === q);
    for (const a of all.slice(0, this.appLimit)) {
      const active = this.view.kind === 'app' && this.view.appId === a.id;
      const metric = this.appSort === 'sent' ? fmtBytes(a.sent) : this.appSort === 'rows' ? `${a.rows.toLocaleString('en-US')} rows` : this.appSort === 'last' ? oleToString(a.last).slice(0, 10) : fmtBytes(a.received);
      const full = art.model.appLabel(a.id);
      ul.append(h('li', {}, h('button', {
        type: 'button',
        class: `app${active ? ' sel' : ''}`,
        title: `${full}\n${a.info?.typeName ?? 'Unknown type'} · AppId ${a.id}`,
        onclick: () => this.showApp(a.id),
      },
      h('span', { class: 'app-name' }, a.label),
      h('span', { class: 'app-metric' }, metric),
      full !== a.label ? h('span', { class: 'app-path' }, full) : null)));
    }
    if (!all.length) ul.append(h('li', { class: 'muted pad' }, 'No app matches this search.'));
    if (all.length > this.appLimit) {
      ul.append(h('li', {}, h('button', { type: 'button', class: 'btn small more', onclick: () => { this.appLimit += APP_LIST_STEP; this.renderAppList(ul); } }, `Show more (${(all.length - this.appLimit).toLocaleString('en-US')} left)`)));
    }
  }

  private showApp(appId: number, tab = -1) {
    const a = this.art?.model.apps().find((x) => x.id === appId);
    if (!a) return;
    const tables = [...a.perTable.keys()].sort((x, y) => (a.perTable.get(y) ?? 0) - (a.perTable.get(x) ?? 0));
    const first = tab >= 0 ? tab : preferredTab(tables).index;
    this.view = { kind: 'app', appId, tab: first };
    this.resetTableState();
    this.render();
  }

  private showBookmark(id: string) {
    this.view = { kind: 'bookmark', id };
    this.resetTableState();
    this.render();
  }

  // ---------- bookmarks ----------

  private bookmarks(): BookmarkDef[] {
    const art = this.art;
    if (!art) return [];
    const m = art.model;
    const out: BookmarkDef[] = [];
    const sectionOrder = ['Apps', 'Network', 'Users', 'Power', 'Notifications', 'Database'];
    const tableBm = (t: SrumTable, section: string): BookmarkDef => ({
      id: `t:${t.index}`,
      section,
      label: t.name,
      description: t.known?.description ?? `Table ${t.ese.name}`,
      count: () => t.rows.length,
      build: () => this.tableResult(t, t.rows, true),
    });
    for (const sec of sectionOrder) {
      for (const k of KNOWN_TABLES.filter((x) => x.section === sec)) {
        const t = m.tables.find((x) => x.known === k);
        if (t) out.push(tableBm(t, sec));
      }
      if (sec === 'Apps') out.push({ id: 'apps', section: sec, label: 'All apps and services', description: 'One row per app or service, with totals across all tables.', count: () => m.apps().length, build: () => this.appsResult() });
      if (sec === 'Network') out.push({ id: 'netapps', section: sec, label: 'Data used per app', description: 'Bytes sent and received per app, added up from Network data usage.', build: () => this.appsResult(true) });
      if (sec === 'Users') out.push({ id: 'users', section: sec, label: 'Users', description: 'Every user id in SRUM, with its SID and name.', count: () => m.users().length, build: () => this.usersResult() });
    }
    for (const t of m.tables.filter((x) => !x.known)) out.push(tableBm(t, 'Database'));
    const deleted = m.tables.reduce((n, t) => n + t.deletedRows.length, 0);
    out.push({ id: 'deleted', section: 'Database', label: 'Deleted records', description: 'Records still in the file but flagged deleted. They may be partial.', count: () => deleted, build: () => this.deletedResult() });
    out.push({ id: 'idmap', section: 'Database', label: 'ID map (SruDbIdMapTable)', description: 'How SRUM turns AppId and UserId numbers into names.', count: () => m.ids.size, build: () => this.idMapResult() });
    out.push({ id: 'info', section: 'Database', label: 'Database information', description: 'File, hashes, ESE header and date range.', build: () => this.infoResult() });
    return out;
  }

  private cached(id: string, make: () => ResultTable): ResultTable {
    let t = this.tableCache.get(id);
    if (!t) {
      t = make();
      this.tableCache.set(id, t);
    }
    return t;
  }

  /** Columns for a SRUM table view: ids first, then names, then the rest. */
  private tableResult(t: SrumTable, rows: SrumRow[], withApp: boolean, title?: string): ResultTable {
    const cols: Column[] = [];
    const lead = ['AutoIncId', 'TimeStamp'];
    for (const k of lead) {
      const c = t.columns.find((x) => x.key === k);
      if (c) cols.push({ key: c.key, label: c.label, mono: c.mono });
    }
    if (t.linksApps) {
      if (withApp) cols.push({ key: '@app', label: 'App' });
      cols.push({ key: '@user', label: 'User' });
    }
    for (const c of t.columns) if (!lead.includes(c.key)) cols.push({ key: c.key, label: c.label, mono: c.mono });
    const notes = [...(t.known?.notes ?? [])];
    if (t.linksApps) notes.push('App and User are looked up from AppId and UserId in SruDbIdMapTable. AppId and UserId are also shown as stored.');
    const ext = this.art?.model.pairing?.extensions.get(t.ese.name.toUpperCase());
    return {
      title: title ?? t.name,
      subtitle: `${t.ese.name}${ext ? ` · ${ext}` : ''}`,
      columns: cols,
      notes,
      rows: rows.map((r) => this.rowOf(t, r)),
    };
  }

  private rowOf(t: SrumTable, r: SrumRow): Row {
    return { key: r.key, cells: t.cells(r), bytes: r.rec.data, tone: r.deleted ? 'deleted' : undefined };
  }

  private appsResult(networkOnly = false): ResultTable {
    const m = this.art!.model;
    const apps = m.apps().slice().sort((a, b) => b.received - a.received || b.rows - a.rows).filter((a) => !networkOnly || a.sent || a.received);
    const net = m.tables.find((t) => t.known?.guid === '{973F5D5C-1D90-4944-BE8E-24B94231A174}');
    return {
      title: networkOnly ? 'Data used per app' : 'All apps and services',
      subtitle: networkOnly ? 'Totals of BytesSent and BytesRecvd from Network data usage' : `${apps.length} apps and services that appear in SRUM tables`,
      notes: [
        'Totals are added up by ForensicChef from the rows of each table. First seen and Last seen are the earliest and latest TimeStamp of those rows.',
        'Double-click a row (or press Enter) to open the app.',
      ],
      columns: [
        { key: 'name', label: 'Name' },
        { key: 'type', label: 'Type' },
        { key: 'id', label: 'AppId' },
        { key: 'sent', label: 'Bytes sent' },
        { key: 'received', label: 'Bytes received' },
        ...(networkOnly ? [{ key: 'netrows', label: 'Network rows' }] : [{ key: 'focus', label: 'In focus (seconds)' }, { key: 'rows', label: 'Rows' }]),
        { key: 'first', label: 'First seen (UTC)', mono: true },
        { key: 'last', label: 'Last seen (UTC)', mono: true },
        { key: 'full', label: 'Full name', mono: true },
      ],
      rows: apps.map((a) => ({
        key: `app:${a.id}`,
        cells: {
          name: a.label,
          type: a.info?.typeName ?? '',
          id: String(a.id),
          sent: String(a.sent),
          received: String(a.received),
          focus: a.inFocusS ? String(a.inFocusS) : '',
          rows: String(a.rows),
          netrows: net ? String(a.perTable.get(net) ?? 0) : '',
          first: Number.isFinite(a.first) ? oleToString(a.first) : '',
          last: Number.isFinite(a.last) ? oleToString(a.last) : '',
          full: m.appLabel(a.id),
        },
        bytes: a.info?.raw ?? undefined,
        goto: { artifactId: 'app', nodeId: String(a.id) },
      })),
    };
  }

  private usersResult(): ResultTable {
    const m = this.art!.model;
    const p = m.pairing;
    return {
      title: 'Users',
      subtitle: p ? `Names from ${p.fileName} (ProfileList) where it has the SID; well-known SIDs are named by Windows convention` : 'Well-known SIDs are named by Windows convention. Load the SOFTWARE hive from the same computer to add user names.',
      notes: ['Rows, Apps, First seen and Last seen are counted by ForensicChef from all SRUM tables.'],
      columns: [
        { key: 'id', label: 'UserId' },
        { key: 'sid', label: 'SID', mono: true },
        { key: 'name', label: 'Name' },
        { key: 'profile', label: 'Profile path (SOFTWARE)' },
        { key: 'rows', label: 'Rows' },
        { key: 'apps', label: 'Apps' },
        { key: 'first', label: 'First seen (UTC)', mono: true },
        { key: 'last', label: 'Last seen (UTC)', mono: true },
      ],
      rows: m.users().map((u) => {
        const sid = m.userSid(u.id);
        const info = m.ids.get(u.id);
        return {
          key: `user:${u.id}`,
          cells: {
            id: String(u.id),
            sid: sid || m.appLabel(u.id),
            name: sid ? m.userName(sid) : '',
            profile: sid ? p?.profiles.get(sid) ?? '' : '',
            rows: String(u.rows),
            apps: String(u.apps.size),
            first: Number.isFinite(u.first) ? oleToString(u.first) : '',
            last: Number.isFinite(u.last) ? oleToString(u.last) : '',
          },
          bytes: info?.raw ?? undefined,
        };
      }),
    };
  }

  private idMapResult(): ResultTable {
    const m = this.art!.model;
    return {
      title: 'ID map (SruDbIdMapTable)',
      subtitle: 'IdType 0 program, 1 service, 2 app package, 3 user SID',
      notes: ['Programs, services and packages are stored as UTF-16 text; user SIDs as binary SIDs. Dates inside program names (for example "!!svchost.exe!2045/05/31:04:32:22!…") are part of the stored text and are not interpreted.'],
      columns: [
        { key: 'index', label: 'IdIndex' },
        { key: 'type', label: 'IdType' },
        { key: 'tname', label: 'Type' },
        { key: 'text', label: 'Value', mono: true },
        { key: 'size', label: 'Blob size' },
      ],
      rows: [...m.ids.values()].map((x) => ({
        key: `id:${x.index}`,
        cells: { index: String(x.index), type: String(x.type), tname: x.typeName, text: x.text, size: x.raw ? String(x.raw.length) : '' },
        bytes: x.raw ?? undefined,
      })),
    };
  }

  private deletedResult(): ResultTable {
    const m = this.art!.model;
    const rows: Row[] = [];
    for (const t of m.tables) {
      for (const r of t.deletedRows) {
        const c = t.cells(r);
        rows.push({
          key: r.key,
          cells: { table: t.name, auto: c.AutoIncId ?? '', ts: c.TimeStamp ?? '', app: c['@app'] ?? '', user: c['@user'] ?? '', size: String(r.rec.data.length) },
          bytes: r.rec.data,
          tone: 'deleted',
          details: [['Table', `${t.name} (${t.ese.name})`], ...t.columns.map((col) => [col.label, c[col.key] ?? ''] as [string, string]), ['App', c['@app'] ?? ''], ['User', c['@user'] ?? '']],
        });
      }
    }
    return {
      title: 'Deleted records',
      subtitle: 'Records flagged deleted in the database pages but not yet overwritten',
      notes: ['These are shown as found. A deleted record can be incomplete; check its bytes in the hex pane.'],
      columns: [
        { key: 'table', label: 'Table' },
        { key: 'auto', label: 'AutoIncId' },
        { key: 'ts', label: 'TimeStamp (UTC)', mono: true },
        { key: 'app', label: 'App' },
        { key: 'user', label: 'User' },
        { key: 'size', label: 'Record size' },
      ],
      rows,
    };
  }

  private infoResult(): ResultTable {
    const art = this.art!;
    const m = art.model;
    const hd = m.db.header;
    const [lo, hi] = m.range();
    const pairs: [string, string][] = [];
    for (const s of art.sources) {
      pairs.push([`${s.role}`, s.file.path]);
      pairs.push(['  Size', `${s.file.size.toLocaleString('en-US')} bytes`]);
      pairs.push(['  SHA-256 at load', s.sha256AtLoad]);
      pairs.push(['  SHA-256 after parsing', `${s.sha256AtCheck ?? ''}${s.unchanged === undefined ? '' : s.unchanged ? ' (unchanged)' : ' (DIFFERENT)'}`]);
    }
    pairs.push(['ESE format', `0x${hd.formatVersion.toString(16).toUpperCase()}, revision ${hd.formatRevision}`]);
    pairs.push(['Page size', `${hd.pageSize} bytes`]);
    pairs.push(['Database state', hd.stateName]);
    pairs.push(['Tables', String(m.tables.length)]);
    pairs.push(['Rows', m.tables.reduce((n, t) => n + t.rows.length, 0).toLocaleString('en-US')]);
    pairs.push(['Deleted records found', m.tables.reduce((n, t) => n + t.deletedRows.length, 0).toLocaleString('en-US')]);
    pairs.push(['Earliest TimeStamp (UTC)', Number.isFinite(lo) ? oleToString(lo) : '']);
    pairs.push(['Latest TimeStamp (UTC)', Number.isFinite(hi) ? oleToString(hi) : '']);
    const p = m.pairing;
    pairs.push(['SOFTWARE pairing', p ? `${p.fileName}: ${p.matchedSids} of ${m.sidsSeen().size} SRUM user SIDs found in ProfileList` : 'Not loaded (optional). Open the SOFTWARE hive from the same computer to add user names.']);
    const notes = ['Pick an app on the left to see all its SRUM rows, or open a bookmark for a whole table.'];
    if (hd.state !== 3) notes.unshift('The database was not shut down cleanly. Recent records may still be in the ESE log files (SRUxxxxx.log), which ForensicChef does not apply yet.');
    if (m.db.warnings.length) notes.push(`Reader notes: ${m.db.warnings.slice(0, 5).join('; ')}${m.db.warnings.length > 5 ? ` (+${m.db.warnings.length - 5} more)` : ''}`);
    return {
      title: 'Database information',
      subtitle: art.subtitle,
      notes,
      columns: [{ key: 'property', label: 'Property' }, { key: 'value', label: 'Value', mono: true }],
      rows: pairs.map(([k, v], i) => ({ key: `info:${i}`, cells: { property: k, value: v } })),
    };
  }

  // ---------- content ----------

  private renderContent() {
    clear(this.content);
    this.current = undefined;
    const art = this.art;
    if (!art || this.view.kind === 'welcome') {
      this.content.append(this.welcome());
      return;
    }
    if (this.view.kind === 'bookmark') {
      const id = this.view.id;
      const b = this.bookmarks().find((x) => x.id === id);
      if (!b) return;
      const t = this.cached(id, () => b.build());
      this.content.append(...this.tableView(t, true));
      return;
    }
    // App view
    const v = this.view;
    const m = art.model;
    const a = m.apps().find((x) => x.id === v.appId);
    if (!a) return;
    const tables = [...a.perTable.keys()].sort((x, y) => x.index - y.index);
    const tab = tables.find((t) => t.index === v.tab) ?? tables[0];
    const full = m.appLabel(a.id);
    const stats: HTMLElement[] = [];
    const stat = (label: string, value: string, title?: string, tz?: boolean) =>
      stats.push(h('div', { class: 'stat', title: title ?? '' }, h('b', {}, value, tz && value ? tzChip('utc') : null), h('span', {}, label)));
    if (a.received || a.sent) {
      stat('Received', fmtBytes(a.received), `${a.received.toLocaleString('en-US')} bytes, total of BytesRecvd`);
      stat('Sent', fmtBytes(a.sent), `${a.sent.toLocaleString('en-US')} bytes, total of BytesSent`);
    }
    if (a.inFocusS) stat('In focus', fmtSeconds(a.inFocusS), `${a.inFocusS.toLocaleString('en-US')} seconds, total of InFocusS`);
    stat('Rows', a.rows.toLocaleString('en-US'));
    stat('First seen', Number.isFinite(a.first) ? oleToString(a.first) : '', 'Earliest TimeStamp of this app\'s rows', true);
    stat('Last seen', Number.isFinite(a.last) ? oleToString(a.last) : '', 'Latest TimeStamp of this app\'s rows', true);
    const headEl = h('div', { class: 'apphead' },
      h('h1', {}, a.label),
      h('div', { class: 'app-full mono' }, full),
      h('div', { class: 'muted small' }, `${a.info?.typeName ?? 'Unknown type'} · AppId ${a.id}${a.info ? ` · IdBlob ${a.info.raw?.length ?? 0} bytes` : ''}`),
      h('div', { class: 'stats' }, stats),
      h('p', { class: 'muted small' }, 'Totals are added up by ForensicChef from this app\'s rows.'),
    );
    const tabs = h('div', { class: 'tabs', role: 'tablist' }, tables.map((t) => h('button', {
      type: 'button',
      role: 'tab',
      class: `tab${t === tab ? ' on' : ''}`,
      'aria-selected': String(t === tab),
      onclick: () => { this.view = { kind: 'app', appId: a.id, tab: t.index }; this.resetTableState(); this.renderContent(); },
    }, t.name, h('span', { class: 'n' }, (a.perTable.get(t) ?? 0).toLocaleString('en-US')))));
    const rows = tab.byApp.get(a.id) ?? [];
    const result = this.cached(`app:${a.id}:${tab.index}`, () => this.tableResult(tab, rows, false, `${tab.name} for ${a.label}`));
    this.content.append(headEl, tabs, ...this.tableView(result, false));
  }

  private filteredRows(t: ResultTable): Row[] {
    let rows = t.rows;
    const f = this.filter.trim().toLowerCase();
    if (this.userFilter) rows = rows.filter((r) => r.cells['@user'] === this.userFilter);
    if (f) rows = rows.filter((r) => Object.values(r.cells).some((v) => v.toLowerCase().includes(f)));
    if (this.sort) {
      const { key, dir } = this.sort;
      rows = rows.slice().sort((a, b) => dir * cmp(a.cells[key] ?? '', b.cells[key] ?? ''));
    }
    return rows;
  }

  private tableView(t: ResultTable, showTitle: boolean): HTMLElement[] {
    this.current = t;
    const out: HTMLElement[] = [];
    if (showTitle) out.push(h('div', { class: 'pathbar' }, h('h1', {}, t.title), t.subtitle ? h('div', { class: 'sub' }, t.subtitle) : null));
    if (t.notes?.length) out.push(h('ul', { class: 'notes' }, t.notes.map((n) => h('li', {}, n))));
    const banner = tzBanner(tablesZones(t));
    if (banner) out.push(banner);
    const filterInput = h('input', { type: 'search', class: 'filter', placeholder: 'Filter rows', 'aria-label': 'Filter rows', value: this.filter });
    filterInput.addEventListener('input', () => { this.filter = filterInput.value; this.page = 0; this.renderTableOnly(); });
    const tools = h('div', { class: 'tools' }, filterInput);
    if (t.columns.some((c) => c.key === '@user')) {
      const users = [...new Set(t.rows.map((r) => r.cells['@user']).filter(Boolean))].sort();
      if (users.length > 1) {
        const sel = h('select', { class: 'user-sel', 'aria-label': 'Filter by user' }, h('option', { value: '' }, 'All users'));
        for (const u of users) {
          const o = h('option', { value: u }, u);
          if (u === this.userFilter) o.selected = true;
          sel.append(o);
        }
        sel.addEventListener('change', () => { this.userFilter = sel.value; this.page = 0; this.renderTableOnly(); });
        tools.append(sel);
      }
    }
    tools.append(h('span', { class: 'count' }), h('span', { class: 'pager' }));
    out.push(tools);
    out.push(h('div', { class: 'table-wrap' }));
    out.push(h('div', { class: 'bottom' },
      h('div', { class: 'pane' }, h('h3', {}, 'Decoded'), h('div', { class: 'details' })),
      h('div', { class: 'pane' }, h('h3', {}, 'Hex'), h('pre', { class: 'hex', 'aria-label': 'Hex view' }))));
    queueMicrotask(() => this.renderTableOnly());
    return out;
  }

  private renderTableOnly() {
    const t = this.current;
    if (!t) return;
    const rows = this.filteredRows(t);
    const pages = Math.max(1, Math.ceil(rows.length / PAGE));
    if (this.page >= pages) this.page = pages - 1;
    const slice = rows.slice(this.page * PAGE, (this.page + 1) * PAGE);
    const wrap = this.content.querySelector('.table-wrap');
    if (wrap) {
      clear(wrap);
      wrap.append(this.renderTable(t, slice));
    }
    const count = this.content.querySelector('.count');
    if (count) count.textContent = rows.length === t.rows.length ? `${t.rows.length.toLocaleString('en-US')} rows` : `${rows.length.toLocaleString('en-US')} of ${t.rows.length.toLocaleString('en-US')} rows`;
    const pager = this.content.querySelector('.pager');
    if (pager) {
      clear(pager);
      if (pages > 1) {
        pager.append(
          h('button', { type: 'button', class: 'btn small', disabled: this.page === 0, onclick: () => { this.page--; this.renderTableOnly(); } }, 'Previous'),
          h('span', { class: 'count' }, ` Rows ${(this.page * PAGE + 1).toLocaleString('en-US')}–${Math.min(rows.length, (this.page + 1) * PAGE).toLocaleString('en-US')} `),
          h('button', { type: 'button', class: 'btn small', disabled: this.page >= pages - 1, onclick: () => { this.page++; this.renderTableOnly(); } }, 'Next'),
        );
      }
    }
    this.renderSelection();
  }

  private renderTable(t: ResultTable, rows: Row[]): HTMLElement {
    if (!t.rows.length) return h('p', { class: 'empty' }, 'Nothing to show here.');
    if (!rows.length) return h('p', { class: 'empty' }, 'No rows match the filter.');
    const thead = h('thead', {}, h('tr', {}, t.columns.map((c) => {
      const active = this.sort?.key === c.key;
      return h('th', { scope: 'col', 'aria-sort': active ? (this.sort!.dir === 1 ? 'ascending' : 'descending') : undefined },
        h('button', {
          type: 'button',
          onclick: () => {
            this.sort = active && this.sort!.dir === 1 ? { key: c.key, dir: -1 } : active ? null : { key: c.key, dir: 1 };
            this.page = 0;
            this.renderTableOnly();
          },
        }, hasValues(t, c.key) ? tzLabel(c.label, c.tz) : splitTz(c.label).text, active ? (this.sort!.dir === 1 ? ' ▲' : ' ▼') : ''));
    })));
    const tbody = h('tbody');
    for (const r of rows) {
      const tr = h('tr', { class: [r.tone || '', r.key === this.selectedRowKey ? 'sel' : ''].join(' ').trim(), tabindex: '0' });
      tr.addEventListener('click', () => this.selectRow(r));
      tr.addEventListener('dblclick', () => this.follow(r));
      tr.addEventListener('keydown', (e) => { if (e.key === 'Enter') { if (r.goto) this.follow(r); else this.selectRow(r); } });
      for (const c of t.columns) {
        const v = r.cells[c.key] ?? '';
        const shown = v.length > 300 ? v.slice(0, 300) + ' …' : v;
        tr.append(h('td', { class: c.mono ? 'mono' : '', title: v.length > 60 ? v.slice(0, 2000) : undefined }, shown));
      }
      tbody.append(tr);
    }
    return h('table', {}, thead, tbody);
  }

  private follow(r: Row) {
    if (r.goto?.artifactId === 'app') this.showApp(Number(r.goto.nodeId));
  }

  private selectRow(r: Row) {
    this.selectedRowKey = r.key;
    this.content.querySelectorAll('tr.sel').forEach((x) => x.classList.remove('sel'));
    const t = this.current;
    if (!t) return;
    const rows = this.filteredRows(t).slice(this.page * PAGE, (this.page + 1) * PAGE);
    const idx = rows.indexOf(r);
    this.content.querySelectorAll('tbody tr')[idx]?.classList.add('sel');
    this.renderSelection();
  }

  private renderSelection() {
    const details = this.content.querySelector('.details');
    const hexPane = this.content.querySelector('.hex');
    const t = this.current;
    if (!details || !hexPane || !t) return;
    clear(details);
    hexPane.textContent = '';
    const r = t.rows.find((x) => x.key === this.selectedRowKey);
    if (!r) {
      details.append(h('p', { class: 'muted' }, 'Select a row to see every field.'));
      return;
    }
    const pairs: [string, string][] = r.details || t.columns.map((c) => [c.label, r.cells[c.key] ?? '']);
    const dl = h('dl');
    for (const [k, v] of pairs) dl.append(h('dt', {}, v ? tzLabel(k) : splitTz(k).text), h('dd', {}, v));
    details.append(dl);
    if (r.tone === 'deleted') details.append(h('p', { class: 'warn small' }, 'Flagged deleted in the database. Values may be partial.'));
    if (r.goto?.artifactId === 'app') {
      const g = r;
      details.append(h('button', { type: 'button', class: 'btn small', onclick: () => this.follow(g) }, 'Open app'));
    }
    hexPane.textContent = r.bytes ? hexDump(r.bytes) : 'No raw bytes for this row.';
    if (r.bytes) hexPane.setAttribute('title', `${r.bytes.length} bytes (record data as stored)${r.bytes.length <= 32 ? `: ${hex(r.bytes)}` : ''}`);
  }

  private welcome(): HTMLElement {
    const c = this.plugin.card;
    return h('div', { class: `welcome tone-${c.tone}` },
      h('span', { class: 'card-icon big' }, pathIcon(c.icon, 34)),
      h('h1', {}, 'Open a SRUM database'),
      h('p', {}, 'Load SRUDB.dat from C:\\Windows\\System32\\sru. Add the SOFTWARE hive from the same computer if you want user names next to SIDs. It is optional.'),
      h('div', { class: 'dropzone' },
        h('div', { class: 'choices' },
          h('button', { type: 'button', class: 'btn primary big', onclick: () => this.fileInput.click() }, icon('file', 18), 'Select files')),
        h('span', { class: 'muted' }, 'or drop the files anywhere on this page'),
        h('div', { class: 'chips' }, c.accepts.map((x) => h('span', { class: 'chip' }, x)))),
      h('ul', { class: 'promises' },
        h('li', {}, 'Runs fully offline. The page blocks all network requests.'),
        h('li', {}, 'Evidence files are only read, never modified.'),
        h('li', {}, 'Every file is hashed (SHA-256) at load and re-checked after parsing.'),
        h('li', {}, 'Times are shown as stored and never converted.')));
  }

  private renderStatus() {
    clear(this.statusBar);
    const offline = networkBlocked();
    this.statusBar.append(
      h('span', { class: offline ? 'ok' : 'warn' }, offline ? '● Offline: network blocked by page policy' : '● Network policy missing'),
      h('span', {}, 'Read-only'),
    );
    const art = this.art;
    if (!art) return;
    const main = art.sources[0];
    const ok = art.sources.every((s) => s.unchanged);
    this.statusBar.append(h('span', { class: `mono ${ok ? 'ok' : 'warn'}`, title: art.sources.map((s) => `${s.file.path}: ${s.sha256AtLoad}`).join('\n') },
      `${main.file.name} · SHA-256 ${main.sha256AtLoad.slice(0, 16)}… · ${ok ? 'unchanged' : 'CHECK FAILED'}`));
    for (const s of art.status()) this.statusBar.append(h('span', { class: s.tone || '' }, s.label));
  }
}

function preferredTab(tables: SrumTable[]): SrumTable {
  const order = ['Network data usage', 'App resource usage', 'App timeline'];
  for (const n of order) {
    const t = tables.find((x) => x.name === n);
    if (t) return t;
  }
  return tables[0];
}

function cmp(a: string, b: string): number {
  if (a === b) return 0;
  if (a === '') return 1;
  if (b === '') return -1;
  const na = Number(a);
  const nb = Number(b);
  if (!Number.isNaN(na) && !Number.isNaN(nb)) return na < nb ? -1 : na > nb ? 1 : 0;
  return a < b ? -1 : 1;
}

export function fmtBytes(n: number): string {
  if (!n) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
}

function fmtSeconds(s: number): string {
  const hh = Math.floor(s / 3600);
  const mm = Math.floor((s % 3600) / 60);
  return hh ? `${hh} h ${mm} m` : mm ? `${mm} m ${s % 60} s` : `${s} s`;
}
