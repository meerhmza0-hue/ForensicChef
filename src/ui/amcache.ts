import type { ArtifactPlugin, Column, EvidenceFile, ResultTable, Row } from '../core/plugin';
import { fromFile, loadEvidence } from '../core/loader';
import { clear, h, icon, pathIcon, showProgress } from './dom';
import { brandLink, networkBlocked } from './chrome';
import { themeToggle } from './theme';
import { hasValues, splitTz, tablesZones, tzBanner, tzChip, tzLabel } from './tz';
import { sortFiles, type AmcacheArtifact } from '../plugins/amcache';
import type { AmCategory, AmRow, CatId } from '../plugins/amcache/model';
import { filesInUserFolders, newestFiles, newestInstalls, nonInboxDrivers, remoteAndVpn } from '../plugins/amcache/dashboard';
import { filetimeToString } from '../core/time';
import { compileFilters, filterBar, noFilters, type Filters } from './filters';

/**
 * Amcache tool page, two tabs (john's pick, layout A, 2026-11-28):
 *   Dashboard  a quick look and plain findings
 *   Data       one chip per category (AmcacheParser names), then the table only
 */

const PAGE = 500;
type Tab = 'dashboard' | 'data';
type DataCat = CatId | 'info';

export class AmcacheApp {
  private life = new AbortController();
  private art?: AmcacheArtifact;
  private tab: Tab = 'dashboard';
  private cat: DataCat = 'assoc';
  private filters: Filters = noFilters();
  private programFilter = '';
  private from = '';
  private to = '';
  private sort: { key: string; dir: 1 | -1 } | null = null;
  private page = 0;

  private tabBar!: HTMLElement;
  private content!: HTMLElement;
  private statusBar!: HTMLElement;
  private overlay!: HTMLElement;
  private busy!: HTMLElement;
  private fileInput!: HTMLInputElement;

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
  }

  // ---------- layout ----------

  private build() {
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
    this.tabBar = h('nav', { class: 'srum-tabs', role: 'tablist', 'aria-label': 'Amcache views' });
    this.content = h('section', { class: 'srum-content', 'aria-live': 'polite' });
    this.statusBar = h('footer', { class: 'status' });
    this.busy = h('div', { class: 'busy hidden', role: 'status' });
    this.overlay = h('div', { class: 'drop hidden' }, h('div', {}, 'Drop Amcache.hve (and its .LOG1 / .LOG2)'), h('small', {}, 'Files are read in this browser only'));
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

  private toast(msg: string) {
    const t = h('div', { class: 'toast warn', role: 'status' }, msg);
    this.root.append(t);
    setTimeout(() => t.remove(), 9000);
  }

  // ---------- loading ----------

  private async open(files: EvidenceFile[]) {
    showProgress(this.busy, `Reading ${files.length} file${files.length === 1 ? '' : 's'}…`);
    await new Promise((r) => setTimeout(r, 30));
    try {
      const { hives, logs, other } = await sortFiles(files);
      const msgs: string[] = [];
      if (hives.length) {
        const res = await loadEvidence([this.plugin], [hives[0], ...logs], (m, f) => showProgress(this.busy, m, f));
        if (this.life.signal.aborted) return;
        if (res.errors.length) msgs.push(`Could not open ${res.errors.map((e) => `${e.file.name}: ${e.message}`).join('; ')}`);
        const art = res.opened[0] as AmcacheArtifact | undefined;
        if (art) {
          this.art = art;
          this.tab = 'dashboard';
          this.cat = 'assoc';
          this.resetFilters();
          const rec = art.recovery;
          if (rec && !rec.applied && logs.length) msgs.push('The transaction logs had nothing newer to apply');
        }
        if (hives.length > 1) msgs.push(`${hives.length - 1} more Amcache file${hives.length > 2 ? 's' : ''} skipped: open one at a time`);
      } else if (logs.length) {
        msgs.push('Open Amcache.hve together with its .LOG1 / .LOG2 files.');
      }
      if (other.length) msgs.push(`${other.length} other file${other.length === 1 ? '' : 's'} skipped (not Amcache.hve or its logs)`);
      // Only problems and skipped files get a pop-up.
      if (msgs.length) this.toast(msgs.join(' · '));
    } catch (e) {
      this.toast(e instanceof Error ? e.message : String(e));
    } finally {
      showProgress(this.busy, '');
      this.render();
    }
  }

  private resetFilters() {
    this.filters = noFilters();
    this.programFilter = '';
    this.from = '';
    this.to = '';
    this.sort = null;
    this.page = 0;
  }

  private openData(cat: DataCat, opts: { program?: string; filter?: string } = {}) {
    this.tab = 'data';
    this.cat = cat;
    this.resetFilters();
    if (opts.program) this.programFilter = opts.program;
    if (opts.filter) this.filters = { text: opts.filter, cols: [] };
    this.render();
    window.scrollTo(0, 0);
  }

  // ---------- render ----------

  private render() {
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

  private dashboard(): HTMLElement {
    const art = this.art!;
    const m = art.model;
    const cat = (id: CatId) => m.category(id)!;
    const card = (title: string, ...body: (Node | string | null)[]) => h('div', { class: 'dbox' }, h('h3', {}, title), ...body);
    const link = (label: string, fn: () => void, title?: string) => h('button', { type: 'button', class: 'linkish', title: title ?? '', onclick: fn }, label);
    const files = cat('assoc').rows.length + cat('unassoc').rows.length;
    const withPath = [...cat('assoc').rows, ...cat('unassoc').rows].filter((r) => r.cells.LowerCaseLongPath).length;
    const drivers = cat('driverBinaries').rows.length;
    const hiveTime = filetimeToString(m.hive.base.lastWritten);

    const summary = h('div', { class: 'dgrid g4' },
      card('Hive', h('div', { class: 'big' }, art.title), h('div', { class: 'sub' }, `${fmtInt(art.sources[0].file.size)} bytes`)),
      card('Hive last written', h('div', { class: 'big mid' }, hiveTime, hiveTime ? tzChip('utc') : null), h('div', { class: 'sub' }, 'As stored in the hive header. Keys inside can be newer.')),
      card('Programs', h('div', { class: 'big' }, link(fmtInt(cat('programs').rows.length), () => this.openData('programs'))), h('div', { class: 'sub' }, `${fmtInt(cat('shortcuts').rows.length)} shortcuts`)),
      card('Files', h('div', { class: 'big' }, link(fmtInt(files), () => this.openData('assoc'))), h('div', { class: 'sub' }, `${fmtInt(withPath)} with a path, ${fmtInt(drivers)} driver binaries`)),
    );

    const counts = h('div', { class: 'counts' });
    for (const c of m.categories) counts.append(link(c.name, () => this.openData(c.id), c.description), h('span', {}, fmtInt(c.rows.length)));

    const fileCat = (r: AmRow): CatId => (m.programsById.has(r.cells.ProgramId ?? '') ? 'assoc' : 'unassoc');
    const openFile = (r: AmRow) => this.openData(fileCat(r), { filter: r.cells.LowerCaseLongPath || r.key.name });

    const newest = newestFiles(m, 10);
    const newestTable = h('table', { class: 'mini' },
      h('thead', {}, h('tr', {}, h('th', {}, 'Key last write', tzChip('utc')), h('th', {}, 'Path'))),
      h('tbody', {}, newest.map((r) => h('tr', {}, h('td', { class: 'mono' }, r.cells['@lw']), h('td', {}, link(r.cells.LowerCaseLongPath, () => openFile(r)))))));

    const list = (rows: AmRow[], label: (r: AmRow) => string, extra: (r: AmRow) => (string | Node)[], open: (r: AmRow) => void, max = 50) =>
      h('ul', { class: 'flist' }, rows.slice(0, max).map((r) => h('li', {}, link(label(r), () => open(r)), h('span', { class: 'muted' }, ...extra(r)))),
        rows.length > max ? h('li', { class: 'muted' }, `and ${fmtInt(rows.length - max)} more`) : null);

    const userFiles = filesInUserFolders(m);
    const userBox = card('Files in user, temp or download folders',
      h('div', { class: 'sub' }, `${fmtInt(userFiles.length)} file entries. Path match only (\\Users\\, \\Temp\\, \\Downloads\\, \\AppData\\, \\$Recycle.Bin\\ …).`),
      userFiles.length ? list(userFiles, (r) => r.cells.LowerCaseLongPath, (r) => [` ${r.cells.Publisher ? r.cells.Publisher : 'no publisher'}`], openFile) : h('p', { class: 'muted' }, 'None found.'));

    const hits = remoteAndVpn(m);
    const byTool = new Map<string, typeof hits>();
    for (const x of hits) byTool.set(x.tool, [...(byTool.get(x.tool) ?? []), x]);
    const catName = (id: CatId) => m.category(id)?.name.replace(/ entries$/, '') ?? id;
    const remoteBox = card('Remote access and VPN tools seen',
      h('div', { class: 'sub' }, 'Name list match on program names, file paths and driver names only. A match says the name is recorded, not that the tool was used.'),
      byTool.size ? h('div', { class: 'findings' }, [...byTool.entries()].map(([tool, xs]) => h('details', { class: 'finding' },
        h('summary', {}, h('b', {}, tool), h('span', { class: 'muted' }, ` ${xs.length} entr${xs.length === 1 ? 'y' : 'ies'}`)),
        h('ul', { class: 'flist' }, xs.map((x) => h('li', {},
          link(x.text, () => (x.cat === 'programs' ? this.openData('programs', { filter: x.row.key.name }) : x.cat === 'driverBinaries' ? this.openData('driverBinaries', { filter: x.row.key.name }) : openFile(x.row))),
          h('span', { class: 'muted' }, ` ${catName(x.cat)}`))))))) : h('p', { class: 'muted' }, 'None found.'));

    const drv = nonInboxDrivers(m);
    const drvBox = card('Drivers not from Windows',
      h('div', { class: 'sub' }, `${fmtInt(drv.length)} driver binaries with DriverInBox = 0. Unsigned ones (DriverSigned = 0) are listed first.`),
      drv.length ? list(drv, (r) => r.cells.DriverName || r.key.name, (r) => [` ${r.cells.DriverCompany ?? ''}`, r.cells.DriverSigned === '0' ? h('b', { class: 'warn' }, ' · not signed') : ''], (r) => this.openData('driverBinaries', { filter: r.key.name })) : h('p', { class: 'muted' }, 'None found.'));

    const installs = newestInstalls(m, 10);
    const instTable = h('table', { class: 'mini' },
      h('thead', {}, h('tr', {}, h('th', {}, 'InstallDate', tzChip('none')), h('th', {}, 'Program'), h('th', {}, 'Version'))),
      h('tbody', {}, installs.map((r) => h('tr', {}, h('td', { class: 'mono' }, r.cells.InstallDate), h('td', {}, link(r.cells.Name ?? r.key.name, () => this.openData('assoc', { program: r.key.name }), 'Open this program\'s files')), h('td', {}, r.cells.Version ?? '')))));

    return h('div', { class: 'dash' },
      summary,
      h('div', { class: 'dgrid g2' },
        card('What is inside', counts),
        card('Files most recently recorded', newest.length ? newestTable : h('p', { class: 'muted' }, 'No file entries with a path.'), h('div', { class: 'sub' }, 'Ordered by key last write time, the closest thing to when Amcache last recorded the file.')),
        userBox,
        remoteBox,
        drvBox,
        card('Programs installed most recently', installs.length ? instTable : h('p', { class: 'muted' }, 'No program entries with an InstallDate.'), h('div', { class: 'sub' }, 'InstallDate as stored by the installer, ordered by that date.')),
      ));
  }

  // ---------- data tab ----------

  private dataTab(): HTMLElement[] {
    const m = this.art!.model;
    const chips = h('div', { class: 'cats' });
    for (const c of m.categories) {
      chips.append(h('button', { type: 'button', class: `cat-chip${this.cat === c.id ? ' on' : ''}`, title: c.description, onclick: () => this.openData(c.id) }, c.name, h('b', {}, fmtInt(c.rows.length))));
    }
    chips.append(h('button', { type: 'button', class: `cat-chip${this.cat === 'info' ? ' on' : ''}`, onclick: () => this.openData('info') }, 'Hive information'));
    if (this.cat === 'info') return [chips, ...this.infoView()];
    const c = m.category(this.cat)!;
    return [chips, ...this.tableView(c)];
  }

  private tableView(c: AmCategory): HTMLElement[] {
    const m = this.art!.model;
    const out: HTMLElement[] = [h('div', { class: 'pathbar' }, h('h1', {}, c.name), h('div', { class: 'sub' }, `${c.keyName === 'Root' ? 'Root' : `Root\\${c.keyName}`} · ${c.description}`))];
    const notes = [...c.notes];
    if (c.id === 'programs') notes.push('Click a row to open that program\'s files.');
    if (notes.length) out.push(h('ul', { class: 'notes' }, notes.map((n) => h('li', {}, n))));
    const probe: ResultTable = { title: '', columns: c.columns, rows: c.rows.slice(0, 300).map((r, i) => m.toRow(r, i)) };
    const banner = tzBanner(tablesZones(probe));
    if (banner) out.push(banner);

    const extra: (HTMLElement | null)[] = [];
    if (this.programFilter && (c.id === 'assoc' || c.id === 'unassoc')) {
      const p = m.programsById.get(this.programFilter);
      extra.push(h('span', { class: 'chip' }, `Program: ${p?.cells.Name ?? this.programFilter} `,
        h('button', { type: 'button', class: 'linkish', 'aria-label': 'Clear program filter', onclick: () => { this.programFilter = ''; this.page = 0; this.render(); } }, '✕')));
    }
    const mk = (label: string, val: string, set: (v: string) => void) => {
      const i = h('input', { type: 'date', class: 'date', value: val, 'aria-label': label });
      i.addEventListener('change', () => { set(i.value); this.page = 0; this.renderRows(c); });
      return h('label', { class: 'muted small' }, label, ' ', i);
    };
    extra.push(h('span', { class: 'muted small' }, 'Key last write'), mk('from', this.from, (v) => { this.from = v; }), mk('to', this.to, (v) => { this.to = v; }), h('span', { class: 'muted small' }, '(UTC days)'));
    extra.push(h('span', { class: 'count' }), h('span', { class: 'pager' }));
    out.push(filterBar({
      columns: c.columns.map((x) => ({ key: x.key, label: splitTz(x.label).text })),
      filters: this.filters,
      onApply: (f) => { this.filters = f; this.page = 0; this.render(); },
      extra,
    }), h('div', { class: 'table-wrap full' }));
    queueMicrotask(() => this.renderRows(c));
    return out;
  }

  private filtered(c: AmCategory): AmRow[] {
    let rows = c.rows;
    if (this.programFilter && (c.id === 'assoc' || c.id === 'unassoc')) rows = rows.filter((r) => r.cells.ProgramId === this.programFilter);
    if (this.from || this.to) {
      rows = rows.filter((r) => {
        const d = r.cells['@lw'].slice(0, 10);
        return !!d && (!this.from || d >= this.from) && (!this.to || d <= this.to);
      });
    }
    const test = compileFilters(this.filters);
    if (test) rows = rows.filter((r) => test((k) => r.cells[k] ?? '', () => Object.values(r.cells).join('\u0001')));
    if (this.sort) {
      const { key, dir } = this.sort;
      rows = rows.slice().sort((a, b) => dir * cmp(a.cells[key] ?? '', b.cells[key] ?? ''));
    }
    return rows;
  }

  private renderRows(c: AmCategory) {
    const m = this.art!.model;
    const rows = this.filtered(c);
    const pages = Math.max(1, Math.ceil(rows.length / PAGE));
    if (this.page >= pages) this.page = pages - 1;
    const slice = rows.slice(this.page * PAGE, (this.page + 1) * PAGE).map((r, i) => ({ row: m.toRow(r, i), src: r }));
    const wrap = this.content.querySelector('.table-wrap');
    if (wrap) {
      clear(wrap);
      wrap.append(this.renderTable(c, slice, () => this.renderRows(c)));
    }
    const count = this.content.querySelector('.count');
    if (count) count.textContent = rows.length === c.rows.length ? `${fmtInt(c.rows.length)} rows` : `${fmtInt(rows.length)} of ${fmtInt(c.rows.length)} rows`;
    const pager = this.content.querySelector('.pager');
    if (pager) {
      clear(pager);
      if (pages > 1) {
        pager.append(
          h('button', { type: 'button', class: 'btn small', disabled: this.page === 0, onclick: () => { this.page--; this.renderRows(c); } }, 'Previous'),
          h('span', { class: 'count' }, ` ${fmtInt(this.page * PAGE + 1)}–${fmtInt(Math.min(rows.length, (this.page + 1) * PAGE))} `),
          h('button', { type: 'button', class: 'btn small', disabled: this.page >= pages - 1, onclick: () => { this.page++; this.renderRows(c); } }, 'Next'),
        );
      }
    }
  }

  private renderTable(c: AmCategory, rows: { row: Row; src: AmRow }[], redraw: () => void): HTMLElement {
    if (!c.rows.length) return h('p', { class: 'empty' }, 'Nothing to show here.');
    if (!rows.length) return h('p', { class: 'empty' }, 'No rows match the filters.');
    // Columns with no value anywhere in this category are left out.
    const all: ResultTable = { title: '', columns: c.columns, rows: c.rows.map((r) => ({ key: '', cells: r.cells })) };
    const cols: Column[] = c.columns.filter((col) => hasValues(all, col.key));
    const probe: ResultTable = { title: '', columns: cols, rows: rows.map((x) => x.row) };
    const thead = h('thead', {}, h('tr', {}, cols.map((col) => {
      const active = this.sort?.key === col.key;
      return h('th', { scope: 'col', 'aria-sort': active ? (this.sort!.dir === 1 ? 'ascending' : 'descending') : undefined },
        h('button', {
          type: 'button',
          onclick: () => {
            this.sort = active && this.sort!.dir === 1 ? { key: col.key, dir: -1 } : active ? null : { key: col.key, dir: 1 };
            this.page = 0;
            redraw();
          },
        }, hasValues(probe, col.key) ? tzLabel(col.label, col.tz) : splitTz(col.label).text, active ? (this.sort!.dir === 1 ? ' ▲' : ' ▼') : ''));
    })));
    const tbody = h('tbody');
    for (const { row, src } of rows) {
      const tr = h('tr');
      if (c.id === 'programs') {
        tr.classList.add('clickable');
        tr.title = 'Open this program\'s files';
        tr.addEventListener('click', () => this.openData('assoc', { program: src.key.name }));
      }
      for (const col of cols) {
        const v = row.cells[col.key] ?? '';
        const shown = v.length > 300 ? v.slice(0, 300) + ' …' : v;
        tr.append(h('td', { class: col.mono ? 'mono' : '', title: v.length > 60 ? v.slice(0, 2000) : undefined }, shown));
      }
      tbody.append(tr);
    }
    return h('table', {}, thead, tbody);
  }

  private infoView(): HTMLElement[] {
    const art = this.art!;
    const m = art.model;
    const b = m.hive.base;
    const pairs: [string, string | (string | HTMLElement)[]][] = [];
    for (const s of art.sources) {
      pairs.push([s.role, s.file.path]);
      pairs.push(['Size', `${fmtInt(s.file.size)} bytes`]);
      pairs.push(['SHA-256', s.sha256AtLoad]);
      if (s.unchanged === false) pairs.push(['WARNING', `The file changed while it was being read. SHA-256 after parsing: ${s.sha256AtCheck}`]);
    }
    pairs.push(['Name stored in the hive', b.fileName]);
    const lw = filetimeToString(b.lastWritten);
    pairs.push(['Hive last written', lw ? [lw, tzChip('utc')] : '']);
    pairs.push(['Sequence numbers', `${b.primarySeq} / ${b.secondarySeq}${b.dirty ? ' (not equal: the hive was not closed cleanly)' : ''}`]);
    pairs.push(['Format version', `${b.major}.${b.minor}`]);
    if (m.tailBytes) pairs.push(['Data after the hive end', `${fmtInt(m.tailBytes)} bytes after file offset 0x${m.hive.declaredEnd.toString(16)} (${fmtInt(m.leftoverCount)} old keys found there are included in the categories, as in AmcacheParser)`]);
    if (art.recovery) pairs.push(['Transaction logs', art.recovery.applied ? 'Applied to an in-memory copy' : 'Loaded, nothing newer to apply']);
    const keys = h('table', { class: 'mini' },
      h('thead', {}, h('tr', {}, h('th', {}, 'Key under Root'), h('th', {}, 'Subkeys'), h('th', {}, 'Values'), h('th', {}, 'Shown in'))),
      h('tbody', {}, m.rootKeys.map((k) => h('tr', {}, h('td', { class: 'mono' }, k.name), h('td', {}, fmtInt(k.subkeys)), h('td', {}, fmtInt(k.values)), h('td', {}, k.main ? 'its own category' : 'Other keys')))));
    const warn = m.hive.warnings.length ? h('ul', { class: 'notes' }, h('li', {}, `Reader notes: ${m.hive.warnings.slice(0, 5).join('; ')}`)) : null;
    return [
      h('div', { class: 'pathbar' }, h('h1', {}, 'Hive information'), h('div', { class: 'sub' }, art.subtitle)),
      warn ?? h('span'),
      h('div', { class: 'dash' },
        h('div', { class: 'dbox' }, h('table', { class: 'mini' }, h('tbody', {}, pairs.map(([k, v]) => h('tr', {}, h('td', {}, k), h('td', { class: 'mono' }, ...(Array.isArray(v) ? v : [v]))))))),
        h('div', { class: 'dbox' }, keys)),
    ];
  }

  // ---------- welcome and status ----------

  private welcome(): HTMLElement {
    const c = this.plugin.card;
    return h('div', { class: `welcome tone-${c.tone}` },
      h('span', { class: 'card-icon big' }, pathIcon(c.icon, 34)),
      h('h1', {}, 'Open an Amcache hive'),
      h('p', {}, 'Load Amcache.hve from C:\\Windows\\AppCompat\\Programs. Add Amcache.hve.LOG1 and .LOG2 from the same folder so recent changes are included.'),
      h('div', { class: 'dropzone' },
        h('div', { class: 'choices' }, h('button', { type: 'button', class: 'btn primary big', onclick: () => this.fileInput.click() }, icon('file', 18), 'Select files')),
        h('span', { class: 'muted' }, 'or drop the files anywhere on this page'),
        h('div', { class: 'chips' }, c.accepts.map((x) => h('span', { class: 'chip' }, x)))),
      h('ul', { class: 'promises' },
        h('li', {}, 'Runs fully offline. The page blocks all network requests.'),
        h('li', {}, 'Evidence files are only read, never modified. Logs are applied in memory.'),
        h('li', {}, 'Times are shown as stored and never converted.')));
  }

  private renderStatus() {
    clear(this.statusBar);
    if (!networkBlocked()) this.statusBar.append(h('span', { class: 'warn' }, '● Network policy missing'));
    this.statusBar.append(h('span', {}, 'Read-only'));
    const art = this.art;
    if (!art) return;
    const main = art.sources[0];
    const failed = art.sources.some((s) => s.unchanged === false);
    this.statusBar.append(h('span', { class: `mono ${failed ? 'warn' : ''}`, title: art.sources.map((s) => `${s.file.path}: ${s.sha256AtLoad}`).join('\n') },
      `${main.file.name} · SHA-256 ${main.sha256AtLoad.slice(0, 16)}…${failed ? ' · CHECK FAILED' : ''}`));
    for (const s of art.status()) this.statusBar.append(h('span', { class: s.tone || '' }, s.label));
  }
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

function fmtInt(n: number): string {
  return n.toLocaleString('en-US');
}
