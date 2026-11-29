import type { ArtifactPlugin, EvidenceFile, ResultTable } from '../core/plugin';
import { fromFile, loadEvidence } from '../core/loader';
import { clear, h, icon, pathIcon, showProgress } from './dom';
import { brandLink, networkBlocked } from './chrome';
import { themeToggle } from './theme';
import { splitTz, tablesZones, tzBanner, tzChip, tzLabel } from './tz';
import { compileFilters, filterBar, filtersKey, noFilters, type Filters } from './filters';
import { KIND_LABEL, ntfsKind, type NtfsArtifact } from '../plugins/ntfs';
import type { SourceRecord, StatusItem } from '../core/plugin';
import type { LazyTable } from '../plugins/ntfs/table';
import { deletedRecords, execInUserFolders, logNamed, logOpCounts, mftCounts, remoteNames, siBeforeFn, usnNewest, usnSummary, zoneStreams, EXEC_EXT } from '../plugins/ntfs/dashboard';

/**
 * NTFS tool page, two tabs (john's pick, layout A, 2026-11-28):
 *   Dashboard  a quick look and plain findings
 *   Data       one chip per loaded table, then the table only
 * Tables can hold millions of rows; cells are built only for the page shown.
 */

const PAGE = 500;

/** What the two-tab page needs from an opened artifact. */
export interface TabArtifact {
  subtitle: string;
  sources: SourceRecord[];
  tables(): LazyTable[];
  status(): StatusItem[];
}
type Tab = 'dashboard' | 'data';

export class NtfsApp {
  protected life = new AbortController();
  protected art?: TabArtifact;
  protected tab: Tab = 'dashboard';
  protected tableId = '';
  protected filters: Filters = noFilters();
  protected from = '';
  protected to = '';
  protected sort: { key: string; dir: 1 | -1 } | null = null;
  protected page = 0;
  protected view?: { id: string; key: string; rows: Int32Array | null };

  protected tabBar!: HTMLElement;
  protected content!: HTMLElement;
  protected statusBar!: HTMLElement;
  protected overlay!: HTMLElement;
  protected busy!: HTMLElement;
  protected fileInput!: HTMLInputElement;

  constructor(protected root: HTMLElement, protected plugin: ArtifactPlugin) {
    this.build();
    this.render();
  }

  hasEvidence(): boolean {
    return !!this.art;
  }

  destroy() {
    this.life.abort();
    this.art = undefined;
  }

  protected build() {
    this.fileInput = h('input', { type: 'file', multiple: true, class: 'hidden', 'aria-hidden': 'true', tabindex: '-1' });
    this.fileInput.addEventListener('change', async () => {
      const list = this.fileInput.files;
      if (list && list.length) await this.open(Array.from(list).map((f) => fromFile(f)));
      this.fileInput.value = '';
    });
    const header = h('header', { class: 'top' },
      brandLink(),
      h('nav', { class: 'crumb', 'aria-label': 'Breadcrumb' }, h('a', { href: '#/' }, 'All tools'), ' / ', h('span', { 'aria-current': 'page' }, this.plugin.card.title)),
      h('div', { class: 'grow' }),
      h('button', { type: 'button', class: 'btn', onclick: () => this.fileInput.click() }, icon('file'), 'Open files'),
      themeToggle());
    this.tabBar = h('nav', { class: 'srum-tabs', role: 'tablist', 'aria-label': `${this.plugin.card.title} views` });
    this.content = h('section', { class: 'srum-content', 'aria-live': 'polite' });
    this.statusBar = h('footer', { class: 'status' });
    this.busy = h('div', { class: 'busy hidden', role: 'status' });
    this.overlay = h('div', { class: 'drop hidden' }, h('div', {}, this.dropLabel()), h('small', {}, 'Files are read in this browser only'));
    this.root.append(header, this.tabBar, this.content, this.statusBar, this.overlay, this.busy, this.fileInput);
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

  protected dropLabel(): string {
    return 'Drop $MFT, $J, $LogFile, $Boot or $I30';
  }

  protected toast(msg: string) {
    const t = h('div', { class: 'toast warn', role: 'status' }, msg);
    this.root.append(t);
    setTimeout(() => t.remove(), 9000);
  }

  protected async open(files: EvidenceFile[]) {
    showProgress(this.busy, `Reading ${files.length} file${files.length === 1 ? '' : 's'}…`);
    await new Promise((r) => setTimeout(r, 30));
    try {
      const msgs: string[] = [];
      const known = await this.select(files, msgs);
      if (known.length) {
        const res = await loadEvidence([this.plugin], known, (m, f) => showProgress(this.busy, m, f));
        if (this.life.signal.aborted) return;
        if (res.errors.length) msgs.push(`Could not open ${res.errors.map((e) => `${e.file.name}: ${e.message}`).join('; ')}`);
        const art = res.opened[0] as unknown as TabArtifact | undefined;
        if (art) {
          this.art = art;
          this.tab = 'dashboard';
          this.tableId = art.tables()[0]?.id ?? '';
          this.resetFilters();
        }
      }
      // Only problems and skipped files get a pop-up.
      if (msgs.length) this.toast(msgs.join(' · '));
    } catch (e) {
      this.toast(e instanceof Error ? e.message : String(e));
    } finally {
      showProgress(this.busy, '');
      this.render();
    }
  }

  /** Pick the files this page opens; explain the others in `msgs`. */
  protected async select(files: EvidenceFile[], msgs: string[]): Promise<EvidenceFile[]> {
    const known: EvidenceFile[] = [];
    const seen = new Set<string>();
    for (const f of files) {
      const k = await ntfsKind(f);
      if (!k) { msgs.push(`${f.name} is not an NTFS file this tool reads`); continue; }
      if (seen.has(k) && k !== 'i30') { msgs.push(`A second ${KIND_LABEL[k]} (${f.name}) was skipped: open one per volume`); continue; }
      seen.add(k);
      known.push(f);
    }
    return known;
  }

  protected resetFilters() {
    this.filters = noFilters();
    this.from = '';
    this.to = '';
    this.sort = null;
    this.page = 0;
    this.view = undefined;
  }

  protected openData(id: string, filter = '') {
    this.tab = 'data';
    this.tableId = id;
    this.resetFilters();
    this.filters = { text: filter, cols: [] };
    this.render();
    window.scrollTo(0, 0);
  }

  protected render() {
    clear(this.tabBar);
    this.tabBar.classList.toggle('hidden', !this.art);
    for (const [id, label] of [['dashboard', 'Dashboard'], ['data', 'Data']] as [Tab, string][]) {
      this.tabBar.append(h('button', {
        type: 'button', role: 'tab', class: `stab${this.tab === id ? ' on' : ''}`, 'aria-selected': String(this.tab === id),
        onclick: () => { this.tab = id; this.render(); },
      }, label));
    }
    clear(this.content);
    if (!this.art) this.content.append(this.welcome());
    else if (this.tab === 'dashboard') this.content.append(this.dashboard());
    else this.content.append(...this.dataTab());
    this.renderStatus();
  }

  // ---------- dashboard ----------

  protected dashboard(): HTMLElement {
    const art = this.art as NtfsArtifact;
    const card = (title: string, ...body: (Node | string | null)[]) => h('div', { class: 'dbox' }, h('h3', {}, title), ...body);
    const link = (label: string, fn: () => void, title?: string) => h('button', { type: 'button', class: 'linkish', title: title ?? '', onclick: fn }, label || '(no name)');
    const none = (t = 'None found.') => h('p', { class: 'muted' }, t);
    const summary = h('div', { class: 'dgrid g4' });
    const boxes: HTMLElement[] = [];
    const rowList = (t: LazyTable, rows: number[], label: (i: number) => string, extra: (i: number) => (string | Node)[], total?: number) =>
      rows.length ? h('ul', { class: 'flist' }, rows.map((i) => h('li', {}, link(label(i), () => this.openData(t.id, t.cell(i, 'name'))), h('span', { class: 'muted' }, ...extra(i)))),
        total !== undefined && total > rows.length ? h('li', { class: 'muted' }, `${fmtInt(total)} in all`) : null) : none();
    const isTime = (k: string) => /^(si|fn)[0-3]$|^ts$/.test(k);
    const timeTable = (t: LazyTable, rows: number[], timeKey: string, timeLabel: string, cols: [string, string][]) =>
      rows.length ? h('table', { class: 'mini fixed' },
        h('colgroup', {}, h('col', { class: 'c-time' }), ...cols.map(([k], n) => h('col', { class: isTime(k) ? 'c-time' : n === 0 ? 'c-name' : '' }))),
        h('thead', {}, h('tr', {}, h('th', {}, timeLabel, tzChip('utc')), ...cols.map(([k, l]) => h('th', {}, ...(isTime(k) ? [l.replace(/\s*\(UTC\)$/, ''), tzChip('utc')] : [l]))))),
        h('tbody', {}, rows.map((i) => h('tr', {}, h('td', { class: 'mono' }, t.cell(i, timeKey)), ...cols.map(([k], n) => {
          const v = t.cell(i, k);
          return h('td', { title: v, class: isTime(k) ? 'mono' : '' }, n === 0 ? link(v, () => this.openData(t.id, t.cell(i, 'name')), v) : v);
        }))))) : none();

    if (art.boot) {
      const b = art.boot;
      summary.append(card('Volume ($Boot)', h('div', { class: 'big mid mono' }, b.serial32 ?? ''), h('div', { class: 'sub' }, `${b.fs}, serial ${b.serial ?? ''}. ${b.totalSectors && b.bytesPerSector ? fmtBytes(b.totalSectors * b.bytesPerSector) + ', ' : ''}clusters of ${fmtInt(b.clusterSize ?? 0)} bytes, file records of ${fmtInt(b.mftRecordSize ?? 0)} bytes.`)));
    }
    const m = art.mft;
    if (m) {
      const c = mftCounts(m);
      summary.append(card('$MFT', h('div', { class: 'big' }, link(fmtInt(c.inUse), () => this.openData('mft'))), h('div', { class: 'sub' }, `records in use of ${fmtInt(c.slots)} slots. ${fmtInt(c.notInUseNamed)} not in use still hold a name.`)));
      const counts = h('div', { class: 'counts rows' });
      for (const [k, v] of [['Record slots', c.slots], ['In use', c.inUse], ['Not in use, name still readable', c.notInUseNamed], ['Folders in use', c.directories], ['Alternate data streams', c.ads], ['Zone.Identifier streams', c.zone], ['Extension records (merged into their base record)', c.extensions], ['Empty slots', c.empty]] as [string, number][]) counts.append(h('span', {}, k), h('span', {}, fmtInt(v)));
      boxes.push(card('$MFT contents', counts));
      boxes.push(card('Deleted files still in $MFT', h('div', { class: 'sub' }, 'Records not in use that still hold a file name, newest $SI record-changed time first. The record can be reused at any time.'),
        timeTable(m, deletedRecords(m), 'si2', 'SI record changed', [['name', 'File name'], ['parentPath', 'Parent path']])));
      const sb = siBeforeFn(m);
      boxes.push(card('$SI created earlier than $FN created', h('div', { class: 'sub' }, `${fmtInt(sb.total)} records. A comparison of two stored times only: $SI times can be set by programs, $FN times usually cannot. Copies, archives and installers also cause this.`),
        timeTable(m, sb.rows, 'si0', 'SI created', [['name', 'File name'], ['fn0', 'FN created (UTC)']])));
      const ex = execInUserFolders(m);
      boxes.push(card('Programs and scripts in user, temp or download folders', h('div', { class: 'sub' }, `${fmtInt(ex.total)} names. Extension and path match only (\\Users\\, \\Temp\\, \\Downloads\\, \\AppData\\, \\ProgramData\\ …), newest $SI created first.`),
        timeTable(m, ex.rows, 'si0', 'SI created', [['name', 'File name'], ['parentPath', 'Parent path']])));
      const z = zoneStreams(m);
      boxes.push(card('Zone.Identifier streams (downloaded or copied in)', h('div', { class: 'sub' }, `${fmtInt(z.length)} streams. Windows writes this stream when a file comes from the internet or another zone; the text is shown as stored.`),
        z.length ? h('ul', { class: 'flist' }, z.slice(0, 40).map((i) => h('li', {}, link(m.cell(i, 'name').replace(/:Zone\.Identifier$/i, ''), () => this.openData('mft', m.cell(i, 'name'))), h('span', { class: 'muted mono' }, ' ', m.cell(i, 'zone').replace(/\r?\n/g, ' ').slice(0, 160)))), z.length > 40 ? h('li', { class: 'muted' }, `and ${fmtInt(z.length - 40)} more`) : null) : none()));
      const rn = remoteNames(m);
      const byTool = new Map<string, number[]>();
      for (const x of rn) byTool.set(x.tool, [...(byTool.get(x.tool) ?? []), x.row]);
      boxes.push(card('Remote access and VPN tools seen', h('div', { class: 'sub' }, 'Name list match on .exe file names only. A match says the name is in $MFT, not that the tool was used.'),
        byTool.size ? h('div', { class: 'findings' }, [...byTool.entries()].map(([tool, rows]) => h('details', { class: 'finding' },
          h('summary', {}, h('b', {}, tool), h('span', { class: 'muted' }, ` ${rows.length} name${rows.length === 1 ? '' : 's'}`)),
          h('ul', { class: 'flist' }, rows.slice(0, 50).map((i) => h('li', {}, link(m.cell(i, 'name'), () => this.openData('mft', m.cell(i, 'name'))), h('span', { class: 'muted' }, ` ${m.cell(i, 'parentPath')}${m.cell(i, 'inUse') === 'No' ? ' · not in use' : ''}`))))))) : none()));
    }
    const u = art.usn;
    if (u) {
      const s = usnSummary(u);
      summary.append(card('USN journal ($J)', h('div', { class: 'big' }, link(fmtInt(u.count), () => this.openData('usn'))), h('div', { class: 'sub' }, s.first >= 0 ? h('span', {}, `records from ${u.cell(s.first, 'ts')} `, tzChip('utc'), ` to ${u.cell(s.last, 'ts')} `, tzChip('utc')) : 'records')));
      boxes.push(card('USN records per day', this.dayChart(s.perDay), h('div', { class: 'sub' }, 'Per UTC day, from the record time stamps.')));
      const del = usnNewest(u, 0x200);
      boxes.push(card('Deleted (FileDelete)', h('div', { class: 'sub' }, `${fmtInt(del.total)} records with FileDelete. Newest first, one line per file name.`), timeTable(u, del.rows, 'ts', 'Timestamp', [['name', 'File name'], ['parentPath', 'Parent path']])));
      const ren = u.renames().slice(-20).reverse();
      boxes.push(card('Renamed (old name → new name)', h('div', { class: 'sub' }, 'RenameOldName followed by RenameNewName for the same file entry and sequence. Newest first.'),
        ren.length ? h('table', { class: 'mini fixed' }, h('colgroup', {}, h('col', { class: 'c-time' }), h('col', {}), h('col', {})), h('thead', {}, h('tr', {}, h('th', {}, 'Timestamp', tzChip('utc')), h('th', {}, 'Old name'), h('th', {}, 'New name'))),
          h('tbody', {}, ren.map(([o, n]) => h('tr', {}, h('td', { class: 'mono' }, u.cell(n, 'ts')), h('td', { title: u.names[o] }, u.names[o]), h('td', { title: u.names[n] }, link(u.names[n], () => this.openData('usn', u.names[n]), u.names[n])))))) : none()));
      const cr = usnNewest(u, 0x100, 20, EXEC_EXT);
      boxes.push(card('Programs and scripts created (FileCreate)', h('div', { class: 'sub' }, `${fmtInt(cr.total)} records. Extension match only, newest first.`), timeTable(u, cr.rows, 'ts', 'Timestamp', [['name', 'File name'], ['parentPath', 'Parent path']])));
    }
    const l = art.log;
    if (l) {
      const rs = [...l.res.restart].sort((a, b) => (a.currentLsn > b.currentLsn ? -1 : 1))[0];
      const recs = l.res.records;
      summary.append(card('$LogFile', h('div', { class: 'big' }, link(fmtInt(l.count), () => this.openData('logfile'))), h('div', { class: 'sub' }, `log records${rs ? `, version ${rs.major}.${rs.minor}, current LSN 0x${rs.currentLsn.toString(16).toUpperCase()}` : ''}${recs.length ? `. LSNs 0x${recs[0].lsn.toString(16).toUpperCase()} to 0x${recs[recs.length - 1].lsn.toString(16).toUpperCase()}` : ''}.`)));
      const ops = logOpCounts(l);
      const oc = h('div', { class: 'counts rows' });
      for (const [k, v] of ops.slice(0, 14)) oc.append(link(k, () => this.openData('logfile', k)), h('span', {}, fmtInt(v)));
      boxes.push(card('$LogFile operations (redo)', oc));
      const created = logNamed(l, [2]);
      boxes.push(card('File records written ($LogFile)', h('div', { class: 'sub' }, `${fmtInt(created.total)} InitializeFileRecordSegment records with a readable name: a file record was set up (often a new file). Newest LSN first.`),
        rowList(l, created.rows, (i) => l.cell(i, 'name'), (i) => [` record ${l.cell(i, 'mftRecord')} · `, l.cell(i, 'c') ? h('span', { class: 'mono' }, l.cell(i, 'c')) : '', l.cell(i, 'c') ? tzChip('utc') : ''], created.total)));
      const freed = logNamed(l, [3]);
      boxes.push(card('File records freed ($LogFile)', h('div', { class: 'sub' }, `${fmtInt(freed.total)} DeallocateFileRecordSegment records with a readable name (from the undo data): a file record was freed (often a deleted file). Newest LSN first.`),
        rowList(l, freed.rows, (i) => l.cell(i, 'name'), (i) => [` record ${l.cell(i, 'mftRecord')}`], freed.total)));
    }
    if (art.i30.length) {
      const all = art.i30.reduce((n, x) => n + x.res.entries.length, 0);
      const slack = art.i30.reduce((n, x) => n + x.res.entries.filter((e) => e.fromSlack).length, 0);
      summary.append(card('$I30', h('div', { class: 'big' }, link(fmtInt(all), () => this.openData(art.i30[0].table.id))), h('div', { class: 'sub' }, `index entries, ${fmtInt(slack)} of them read from slack space.`)));
    }
    return h('div', { class: 'dash' }, h('div', { class: 'tznote' }, 'Times are stored by Windows as UTC.'), summary, boxes.length ? h('div', { class: 'dgrid g2' }, ...boxes) : null);
  }

  protected dayChart(days: { day: string; n: number }[]): HTMLElement | SVGElement {
    if (!days.length) return h('p', { class: 'muted' }, 'No records with a time stamp.');
    const W = 600;
    const H = 150;
    const padL = 54;
    const padB = 20;
    const max = Math.max(...days.map((d) => d.n)) || 1;
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    svg.setAttribute('class', 'cpu');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'USN records per day');
    const el = (tag: string, attrs: Record<string, string>, text?: string) => {
      const e = document.createElementNS(ns, tag);
      for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
      if (text) e.textContent = text;
      svg.append(e);
      return e;
    };
    const plotH = H - padB - 8;
    for (const f of [0, 0.5, 1]) {
      const y = 8 + plotH * (1 - f);
      el('line', { x1: String(padL), x2: String(W), y1: String(y), y2: String(y), class: 'grid' });
      el('text', { x: String(padL - 6), y: String(y + 3), 'text-anchor': 'end', class: 'ax' }, fmtInt(Math.round(max * f)));
    }
    const bw = (W - padL) / days.length;
    days.forEach((d, i) => {
      const hgt = (d.n / max) * plotH;
      const r = el('rect', { x: (padL + i * bw + bw * 0.12).toFixed(1), y: (8 + plotH - hgt).toFixed(1), width: Math.max(1, bw * 0.76).toFixed(1), height: Math.max(1, hgt).toFixed(1), class: 'bar' });
      const t = document.createElementNS(ns, 'title');
      t.textContent = `${d.day} (UTC day): ${fmtInt(d.n)} records`;
      r.append(t);
    });
    for (const i of [...new Set([0, Math.floor(days.length / 2), days.length - 1])]) {
      el('text', { x: (padL + i * bw + bw / 2).toFixed(1), y: String(H - 4), 'text-anchor': i === 0 ? 'start' : i === days.length - 1 ? 'end' : 'middle', class: 'ax' }, days[i].day);
    }
    return svg as unknown as SVGElement;
  }

  // ---------- data tab ----------

  protected dataTab(): HTMLElement[] {
    const art = this.art!;
    const chips = h('div', { class: 'cats' });
    const tables = art.tables();
    for (const t of tables) {
      chips.append(h('button', { type: 'button', class: `cat-chip${this.tableId === t.id ? ' on' : ''}`, title: t.description, onclick: () => this.openData(t.id) }, t.name, h('b', {}, fmtInt(t.count))));
    }
    chips.append(h('button', { type: 'button', class: `cat-chip${this.tableId === 'info' ? ' on' : ''}`, onclick: () => this.openData('info') }, 'File information'));
    if (this.tableId === 'info') return [chips, ...this.infoView()];
    const t = tables.find((x) => x.id === this.tableId) ?? tables[0];
    if (!t) return [chips];
    this.tableId = t.id;
    return [chips, ...this.tableView(t)];
  }

  protected tableView(t: LazyTable): HTMLElement[] {
    const out: HTMLElement[] = [h('div', { class: 'pathbar' }, h('h1', {}, t.name), h('div', { class: 'sub' }, t.description))];
    if (t.notes.length) out.push(h('ul', { class: 'notes' }, t.notes.map((n) => h('li', {}, n))));
    const probe: ResultTable = { title: '', columns: t.columns, rows: Array.from({ length: Math.min(300, t.count) }, (_, i) => ({ key: String(i), cells: Object.fromEntries(t.columns.map((c) => [c.key, t.cell(i, c.key)])) })) };
    const banner = tzBanner(tablesZones(probe));
    if (banner) out.push(banner);
    const extra: HTMLElement[] = [];
    if (t.times) {
      const mk = (label: string, val: string, set: (v: string) => void) => {
        const i = h('input', { type: 'date', class: 'date', value: val, 'aria-label': label });
        i.addEventListener('change', () => { set(i.value); this.page = 0; this.view = undefined; this.renderRows(t); });
        return h('label', { class: 'muted small' }, label, ' ', i);
      };
      extra.push(h('span', { class: 'muted small' }, 'Any time in the row'), mk('from', this.from, (v) => { this.from = v; }), mk('to', this.to, (v) => { this.to = v; }), h('span', { class: 'muted small' }, '(UTC days)'));
    }
    extra.push(h('span', { class: 'count' }), h('span', { class: 'pager' }));
    const bar = filterBar({
      columns: t.columns.map((c) => ({ key: c.key, label: splitTz(c.label).text })),
      filters: this.filters,
      placeholder: t.searchHint ?? 'Search all columns. Enter',
      onApply: (f) => { this.filters = f; this.page = 0; this.view = undefined; this.render(); },
      extra,
    });
    out.push(bar, h('div', { class: 'table-wrap full' }));
    queueMicrotask(() => this.renderRows(t));
    return out;
  }

  /** Row numbers that pass the filters, in the chosen order (null = all rows, file order). */
  protected rowsFor(t: LazyTable): Int32Array | null {
    const key = JSON.stringify([filtersKey(this.filters), this.from, this.to, this.sort]);
    if (this.view && this.view.id === t.id && this.view.key === key) return this.view.rows;
    const test = compileFilters(this.filters);
    let rows: Int32Array | null = null;
    if (test || this.from || this.to) {
      const keep: number[] = [];
      for (let i = 0; i < t.count; i++) {
        if (test && !test((c) => t.cell(i, c), () => t.searchText(i))) continue;
        if ((this.from || this.to) && t.times) {
          const ok = t.times(i).some((v) => { const d = v.slice(0, 10); return (!this.from || d >= this.from) && (!this.to || d <= this.to); });
          if (!ok) continue;
        }
        keep.push(i);
      }
      rows = Int32Array.from(keep);
    }
    if (this.sort) {
      const { key: col, dir } = this.sort;
      const base = rows ?? Int32Array.from({ length: t.count }, (_, i) => i);
      const keys = Array.from(base, (i) => (t.sortKey ? t.sortKey(i, col) : t.cell(i, col) || undefined));
      const idx = Array.from(base.keys());
      idx.sort((a, b) => dir * cmpKey(keys[a], keys[b]) || a - b);
      rows = Int32Array.from(idx, (k) => base[k]);
    }
    this.view = { id: t.id, key, rows };
    return rows;
  }

  protected renderRows(t: LazyTable) {
    const rows = this.rowsFor(t);
    const total = rows ? rows.length : t.count;
    const pages = Math.max(1, Math.ceil(total / PAGE));
    if (this.page >= pages) this.page = pages - 1;
    const at = (k: number) => (rows ? rows[k] : k);
    const slice: number[] = [];
    for (let k = this.page * PAGE; k < Math.min(total, (this.page + 1) * PAGE); k++) slice.push(at(k));
    const wrap = this.content.querySelector('.table-wrap');
    if (wrap) {
      clear(wrap);
      wrap.append(this.renderTable(t, slice, total));
    }
    const count = this.content.querySelector('.count');
    if (count) count.textContent = total === t.count ? `${fmtInt(t.count)} rows` : `${fmtInt(total)} of ${fmtInt(t.count)} rows`;
    const pager = this.content.querySelector('.pager');
    if (pager) {
      clear(pager);
      if (pages > 1) {
        pager.append(
          h('button', { type: 'button', class: 'btn small', disabled: this.page === 0, onclick: () => { this.page--; this.renderRows(t); } }, 'Previous'),
          h('span', { class: 'count' }, ` ${fmtInt(this.page * PAGE + 1)}–${fmtInt(Math.min(total, (this.page + 1) * PAGE))} `),
          h('button', { type: 'button', class: 'btn small', disabled: this.page >= pages - 1, onclick: () => { this.page++; this.renderRows(t); } }, 'Next'),
        );
      }
    }
  }

  protected renderTable(t: LazyTable, rows: number[], total: number): HTMLElement {
    if (!t.count) return h('p', { class: 'empty' }, 'Nothing to show here.');
    if (!total) return h('p', { class: 'empty' }, 'No rows match the filters.');
    const cells = rows.map((i) => t.columns.map((c) => t.cell(i, c.key)));
    // Small tables leave out columns with no value anywhere; big ones only on this page.
    const colHas = t.columns.map((_, k) => cells.some((r) => r[k] !== ''));
    const allHas = t.count <= 20000 ? t.columns.map((c) => { for (let i = 0; i < t.count; i++) if (t.cell(i, c.key)) return true; return false; }) : t.columns.map(() => true);
    const cols = t.columns.map((c, k) => ({ c, k })).filter((x) => allHas[x.k]);
    const thead = h('thead', {}, h('tr', {}, cols.map(({ c, k }) => {
      const active = this.sort?.key === c.key;
      return h('th', { scope: 'col', 'aria-sort': active ? (this.sort!.dir === 1 ? 'ascending' : 'descending') : undefined },
        h('button', {
          type: 'button',
          title: t.count > 200000 ? 'Sorting a large table takes a few seconds' : '',
          onclick: () => {
            this.sort = active && this.sort!.dir === 1 ? { key: c.key, dir: -1 } : active ? null : { key: c.key, dir: 1 };
            this.page = 0;
            this.view = undefined;
            showProgress(this.busy, 'Sorting…');
            setTimeout(() => { this.renderRows(t); showProgress(this.busy, ''); }, 30);
          },
        }, colHas[k] ? tzLabel(c.label, c.tz) : splitTz(c.label).text, active ? (this.sort!.dir === 1 ? ' ▲' : ' ▼') : ''));
    })));
    const tbody = h('tbody');
    for (const r of cells) {
      const tr = h('tr');
      for (const { c, k } of cols) {
        const v = r[k];
        const shown = v.length > 300 ? v.slice(0, 300) + ' …' : v;
        tr.append(h('td', { class: c.mono ? 'mono' : '', title: v.length > 60 ? v.slice(0, 2000) : undefined }, shown));
      }
      tbody.append(tr);
    }
    return h('table', {}, thead, tbody);
  }

  protected infoView(): HTMLElement[] {
    const art = this.art as NtfsArtifact;
    const pairs: [string, string][] = [];
    for (const s of art.sources) {
      pairs.push([s.role, s.file.path]);
      pairs.push(['Size', `${fmtInt(s.file.size)} bytes`]);
      pairs.push(['SHA-256', s.sha256AtLoad]);
      if (s.unchanged === false) pairs.push(['WARNING', `The file changed while it was being read. SHA-256 after parsing: ${s.sha256AtCheck}`]);
    }
    const facts: [string, string][] = this.facts();
    if (art.mft) {
      const m = art.mft;
      facts.push(['$MFT record size', `${fmtInt(m.recordSize)} bytes (from the first record's header)`]);
      facts.push(['$MFT record slots', fmtInt(m.records)]);
      facts.push(['Rows shown', `${fmtInt(m.count)} (one per file name and per alternate data stream)`]);
      if (m.badFixups) facts.push(['Update sequence check failed', `${fmtInt(m.badFixups)} records`]);
      if (m.baad) facts.push(['Records marked BAAD', fmtInt(m.baad)]);
    }
    if (art.usn) {
      const u = art.usn;
      facts.push(['USN records', fmtInt(u.count)]);
      if (u.firstDataOffset >= 0) facts.push(['First record at file offset', `0x${u.firstDataOffset.toString(16).toUpperCase()} (${fmtInt(u.firstDataOffset)} bytes of freed space before it)`]);
      if (u.unreadBytes) facts.push(['Non-zero bytes not readable as records', fmtInt(u.unreadBytes)]);
    }
    if (art.log) {
      const r = art.log.res;
      facts.push(['$LogFile log pages', `${fmtInt(r.pages)} (${fmtInt(r.bufferPages)} buffer pages at the start, normal pages from offset 0x${r.firstLogPage.toString(16).toUpperCase()})`]);
      facts.push(['$LogFile records', fmtInt(r.records.length)]);
      if (r.badFixupPages) facts.push(['Pages that failed the update sequence check', fmtInt(r.badFixupPages)]);
      facts.push(['Sizes used for MFT record numbers', art.log.sizesKnown ? `clusters ${fmtInt(art.log.clusterSize)} bytes, records ${fmtInt(art.log.recordSize)} bytes (from $Boot)` : 'clusters 4,096 bytes, records 1,024 bytes (usual values; $Boot not loaded)']);
    }
    const tbl = (p: [string, string][]) => h('div', { class: 'dbox' }, h('table', { class: 'mini' }, h('tbody', {}, p.map(([k, v]) => h('tr', {}, h('td', {}, k), h('td', { class: 'mono' }, v))))));
    return [h('div', { class: 'pathbar' }, h('h1', {}, 'File information'), h('div', { class: 'sub' }, art.subtitle)), h('div', { class: 'dash' }, tbl(pairs), facts.length ? tbl(facts) : h('span'))];
  }

  /** Extra lines for the File information view. */
  protected facts(): [string, string][] {
    return [];
  }

  // ---------- welcome and status ----------

  protected welcome(): HTMLElement {
    const c = this.plugin.card;
    return h('div', { class: `welcome tone-${c.tone}` },
      h('span', { class: 'card-icon big' }, pathIcon(c.icon, 34)),
      h('h1', {}, 'Open NTFS files'),
      h('p', {}, 'Load $MFT, $J ($Extend\\$UsnJrnl:$J, with $Max if you have it), $LogFile, $Boot or $I30 exported from one volume. Load them together so $J and $LogFile rows get paths from $MFT.'),
      h('div', { class: 'dropzone' },
        h('div', { class: 'choices' }, h('button', { type: 'button', class: 'btn primary big', onclick: () => this.fileInput.click() }, icon('file', 18), 'Select files')),
        h('span', { class: 'muted' }, 'or drop the files anywhere on this page'),
        h('div', { class: 'chips' }, c.accepts.map((x) => h('span', { class: 'chip' }, x)))),
      h('ul', { class: 'promises' },
        h('li', {}, 'Runs fully offline. The page blocks all network requests.'),
        h('li', {}, 'Evidence files are only read, never modified. Large files are read in slices.'),
        h('li', {}, 'Times are shown as stored and never converted.')));
  }

  protected renderStatus() {
    clear(this.statusBar);
    if (!networkBlocked()) this.statusBar.append(h('span', { class: 'warn' }, '● Network policy missing'));
    this.statusBar.append(h('span', {}, 'Read-only'));
    const art = this.art;
    if (!art) return;
    const failed = art.sources.some((s) => s.unchanged === false);
    for (const s of art.sources) {
      this.statusBar.append(h('span', { class: `mono ${s.unchanged === false ? 'warn' : ''}`, title: `${s.file.path}: ${s.sha256AtLoad}` }, `${s.file.name} · SHA-256 ${s.sha256AtLoad.slice(0, 12)}…${s.unchanged === false ? ' · CHECK FAILED' : ''}`));
    }
    void failed;
    for (const s of art.status()) this.statusBar.append(h('span', { class: s.tone || '' }, s.label));
  }
}

function cmpKey(a: number | string | bigint | undefined, b: number | string | bigint | undefined): number {
  if (a === b) return 0;
  if (a === undefined) return 1;
  if (b === undefined) return -1;
  if (typeof a === 'string' || typeof b === 'string') {
    const na = Number(a);
    const nb = Number(b);
    if (!Number.isNaN(na) && !Number.isNaN(nb)) return na < nb ? -1 : na > nb ? 1 : 0;
    return String(a) < String(b) ? -1 : 1;
  }
  return a < b ? -1 : a > b ? 1 : 0;
}

function fmtInt(n: number): string {
  return n.toLocaleString('en-US');
}

function fmtBytes(n: number): string {
  if (n >= 2 ** 30) return `${(n / 2 ** 30).toFixed(1)} GiB`;
  if (n >= 2 ** 20) return `${(n / 2 ** 20).toFixed(1)} MiB`;
  return `${fmtInt(n)} bytes`;
}
