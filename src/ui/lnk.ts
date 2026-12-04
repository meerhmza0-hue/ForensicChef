import type { ArtifactPlugin, Column, EvidenceFile, ResultTable } from '../core/plugin';
import { fromFile, loadEvidence } from '../core/loader';
import { clear, h, icon, pathIcon, reveal, showProgress } from './dom';
import { brandLink, networkBlocked } from './chrome';
import { themeToggle } from './theme';
import { hasValues, splitTz, tablesZones, tzBanner, tzChip, tzLabel } from './tz';
import { compileFilters, filterBar, noFilters, type Filters } from './filters';
import { hexDump } from './hexdump';
import { lnkFiles, type JlFile, type LnkArtifact, type ShortcutRow } from '../plugins/lnk';
import { attrText } from '../plugins/lnk/shellitems';
import type { PropValue } from '../plugins/lnk/propstore';

/**
 * LNK and Jump List tool page (john's pick, 2026-12-04: layout A, Dashboard
 * and Data). The Data tab lists every shortcut, loose or inside a jump list,
 * in one table; a row opens the shortcut with all its structures and bytes.
 * A second view lists every loaded file (jump list headers, streams,
 * categories, empty files). No export.
 *
 * Time tags (john, 2026-12-04): header target times, DestList last used,
 * property store FILETIMEs and UUID droid times are UTC; shell item FAT
 * dates have no time zone.
 */

const PAGE = 500;
type Tab = 'dashboard' | 'data';
type Sub = 'overview' | 'shell' | 'props' | 'extra' | 'hex';
type View = { kind: 'all' } | { kind: 'files' } | { kind: 'item'; id: number; sub: Sub } | { kind: 'file'; idx: number };

interface GRow { key: string; cells: Record<string, string>; open?: () => void; tone?: 'warn' }
interface GTable { id: string; title: string; subtitle?: string; notes?: string[]; columns: Column[]; rows: GRow[] }

/** Columns that hold paths or free text: shown in full, wrapped inside a wide cell. Other columns stay on one line, never cut. */
const WRAP_COLS = new Set(['target', 'args', 'idpath', 'workdir', 'rel', 'icon', 'name', 'net', 'note', 'path', 'file', 'status', 'label', 'category']);

const fmtInt = (n: number | bigint) => n.toLocaleString('en-US');
const plural = (n: number, w: string) => `${fmtInt(n)} ${w}${n === 1 ? '' : 's'}`;
const SOURCE_TEXT = { '.lnk': '.lnk file', Automatic: 'Automatic jump list', Custom: 'Custom jump list' } as const;
const KIND_TEXT = { lnk: 'Shortcut (.lnk)', auto: 'Automatic jump list', custom: 'Custom jump list' } as const;

export class LnkApp {
  private life = new AbortController();
  private art?: LnkArtifact;
  private tab: Tab = 'dashboard';
  private view: View = { kind: 'all' };
  private filters: Filters = noFilters();
  private sort: { key: string; dir: 1 | -1 } | null = null;
  private page = 0;

  private tabBar!: HTMLElement;
  private body!: HTMLElement;
  private statusBar!: HTMLElement;
  private overlay!: HTMLElement;
  private busy!: HTMLElement;
  private fileInput!: HTMLInputElement;
  private folderInput!: HTMLInputElement;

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
    this.folderInput = h('input', { type: 'file', class: 'hidden', 'aria-hidden': 'true', tabindex: '-1' });
    this.folderInput.setAttribute('webkitdirectory', '');
    this.folderInput.setAttribute('directory', '');
    for (const inp of [this.fileInput, this.folderInput]) {
      inp.addEventListener('change', async () => {
        const list = inp.files;
        if (list && list.length) await this.open(Array.from(list).map((f) => fromFile(f)), inp === this.fileInput);
        inp.value = '';
      });
    }
    const header = h('header', { class: 'top' },
      brandLink(),
      h('nav', { class: 'crumb', 'aria-label': 'Breadcrumb' }, h('a', { href: '#/' }, 'All tools'), ' / ', h('span', { 'aria-current': 'page' }, this.plugin.card.title)),
      h('div', { class: 'grow' }),
      h('button', { type: 'button', class: 'btn', onclick: () => this.fileInput.click() }, icon('file'), 'Open files'),
      h('button', { type: 'button', class: 'btn', onclick: () => this.folderInput.click() }, icon('folder'), 'Open folder'),
      themeToggle());
    this.tabBar = h('nav', { class: 'srum-tabs', role: 'tablist', 'aria-label': 'LNK and Jump List views' });
    this.body = h('div', { class: 'srum-content pf-body', 'aria-live': 'polite' });
    this.statusBar = h('footer', { class: 'status' });
    this.busy = h('div', { class: 'busy hidden', role: 'status' });
    this.overlay = h('div', { class: 'drop hidden' }, h('div', {}, 'Drop shortcuts and jump lists'), h('small', {}, 'Files are read in this browser only'));
    this.root.append(header, this.tabBar, this.body, this.statusBar, this.overlay, this.busy, this.fileInput, this.folderInput);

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

  private toast(msg: string, tone: 'warn' | 'ok' = 'warn') {
    const t = h('div', { class: `toast ${tone}`, role: 'status' }, msg);
    this.root.append(t);
    setTimeout(() => t.remove(), 9000);
  }

  // ---------- loading ----------

  /** pickedFiles: opened with the Windows Open dialog, which hands the browser a shortcut's target instead of the .lnk. */
  private async open(files: EvidenceFile[], pickedFiles = false) {
    showProgress(this.busy, `Checking ${fmtInt(files.length)} file${files.length === 1 ? '' : 's'}…`);
    await new Promise((r) => setTimeout(r, 30));
    try {
      const got = lnkFiles(files);
      if (!got.length) {
        this.toast(pickedFiles
          ? `No shortcut or jump list in what was opened (${files.map((f) => f.name).slice(0, 3).join(', ')}${files.length > 3 ? ', …' : ''}). The Windows Open dialog gives the browser the file a .lnk points to, not the .lnk itself. Use Select a folder, or drag the .lnk files onto this page.`
          : 'No .lnk, automaticDestinations-ms or customDestinations-ms files found in what was opened.');
        return;
      }
      const res = await loadEvidence([this.plugin], got, (m, f) => showProgress(this.busy, m, f));
      if (this.life.signal.aborted) return;
      if (res.errors.length) this.toast(`Could not open: ${res.errors.map((e) => e.message).join('; ')}`);
      else if (pickedFiles && got.length < files.length) {
        const left = files.filter((f) => !got.includes(f)).map((f) => f.name);
        this.toast(`${left.length} selected file${left.length === 1 ? ' is' : 's are'} not a shortcut or jump list (${left.slice(0, 3).join(', ')}${left.length > 3 ? ', …' : ''}). If you picked .lnk files, Windows gave the browser their targets instead: use Select a folder or drag and drop.`);
      }
      const art = res.opened[0] as LnkArtifact | undefined;
      if (art) {
        this.art = art;
        this.tab = 'dashboard';
        this.view = art.rows.length === 1 ? { kind: 'item', id: 0, sub: 'overview' } : { kind: 'all' };
        this.resetTable();
      }
    } catch (e) {
      this.toast(e instanceof Error ? e.message : String(e));
    } finally {
      showProgress(this.busy, '');
      this.render();
    }
  }

  private resetTable() {
    this.filters = noFilters();
    this.sort = null;
    this.page = 0;
  }

  private go(view: View, filters?: Filters) {
    this.tab = 'data';
    this.view = view;
    this.resetTable();
    if (filters) this.filters = filters;
    this.render();
  }

  private filterBy(col: string, value: string, op: 'is' | 'contains' = 'is') {
    this.go({ kind: 'all' }, { text: '', cols: [{ col, op, value }] });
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
    clear(this.body);
    if (!this.art) this.body.append(this.welcome());
    else if (this.tab === 'dashboard') this.body.append(this.dashboard());
    else this.body.append(this.dataTab());
    this.renderStatus();
  }

  private fileOf(r: ShortcutRow): JlFile {
    return this.art!.files[r.fileIdx];
  }

  private rowName(r: ShortcutRow): string {
    const f = this.fileOf(r);
    if (r.source === '.lnk') return f.file.name;
    if (r.source === 'Automatic') return `${f.file.name} · stream ${r.streamName}`;
    return `${f.file.name} · ${r.category ?? ''}`;
  }

  private target(r: ShortcutRow): string {
    return r.lnk?.targetPath || r.dest?.path || '';
  }

  // ---------- dashboard ----------

  private dashboard(): HTMLElement {
    const art = this.art!;
    const card = (title: string, ...body: (Node | string | null)[]) => h('div', { class: 'dbox' }, h('h3', {}, title), ...body);
    const link = (label: string, fn: () => void, title?: string) => h('button', { type: 'button', class: 'linkish', title: title ?? '', onclick: fn }, label);
    const files = art.files;
    const lnkF = files.filter((f) => f.kind === 'lnk');
    const autoF = files.filter((f) => f.kind === 'auto');
    const custF = files.filter((f) => f.kind === 'custom');
    const lnkRows = art.rows.filter((r) => r.source === '.lnk' && r.lnk);
    const autoRows = art.rows.filter((r) => r.source === 'Automatic');
    const custRows = art.rows.filter((r) => r.source === 'Custom');
    const pinned = autoRows.filter((r) => r.dest && r.dest.pinStatus >= 0);
    const versions = [...new Set(autoF.map((f) => f.auto?.header?.version).filter((v) => v !== undefined))].sort();

    const summary = h('div', { class: 'dgrid g4' },
      card('Shortcuts (.lnk)', h('div', { class: 'big' }, link(fmtInt(lnkRows.length), () => this.filterBy('source', SOURCE_TEXT['.lnk']))),
        h('div', { class: 'sub' }, `${plural(lnkF.length, '.lnk file')} loaded · ${fmtInt(lnkF.filter((f) => f.empty).length)} with no data${lnkF.some((f) => f.error) ? ` · ${fmtInt(lnkF.filter((f) => f.error).length)} not parsed` : ''}`)),
      card('Automatic jump lists', h('div', { class: 'big' }, link(fmtInt(autoF.length), () => this.go({ kind: 'files' }))),
        h('div', { class: 'sub' }, `${plural(autoRows.length, 'DestList entry').replace('entrys', 'entries')} · ${fmtInt(pinned.length)} pinned · ${fmtInt(autoF.filter((f) => f.empty).length)} empty${versions.length ? ` · DestList version ${versions.join(', ')}` : ''}`)),
      card('Custom jump lists', h('div', { class: 'big' }, link(fmtInt(custF.length), () => this.go({ kind: 'files' }))),
        h('div', { class: 'sub' }, `${plural(custRows.length, 'shortcut')} inside · ${fmtInt(custF.filter((f) => f.empty).length)} empty${custF.some((f) => f.error) ? ` · ${fmtInt(custF.filter((f) => f.error).length)} not parsed` : ''}`)),
      card('Pinned', h('div', { class: 'big' }, pinned.length ? link(fmtInt(pinned.length), () => this.filterBy('pinned', 'Yes')) : '0'),
        h('div', { class: 'sub' }, 'Automatic jump list entries the user pinned')));

    const recent = autoRows.filter((r) => r.dest?.lastUsed).sort((a, b) => (a.dest!.lastUsed < b.dest!.lastUsed ? 1 : -1));
    const recentBox = card('Most recently used (DestList)',
      recent.length ? h('table', { class: 'mini fixed' },
        h('colgroup', {}, h('col', { class: 'c-time' }), h('col', {}), h('col', { class: 'c-note' })),
        h('thead', {}, h('tr', {}, h('th', {}, 'Last used', tzChip('utc')), h('th', {}, 'Path'), h('th', {}, 'AppID'))),
        h('tbody', {}, recent.slice(0, 12).map((r) => h('tr', {},
          h('td', { class: 'mono' }, r.dest!.lastUsed),
          h('td', {}, link(this.target(r), () => this.go({ kind: 'item', id: r.id, sub: 'overview' }), this.target(r))),
          h('td', { class: 'mono muted' }, this.fileOf(r).appId))))) : h('p', { class: 'muted' }, 'No DestList times loaded.'),
      recent.length > 12 ? h('div', { class: 'sub' }, `and ${fmtInt(recent.length - 12)} more (sort Last used in the Data tab).`) : null);

    // Volumes and machines.
    const vols = new Map<string, number>();
    const machines = new Map<string, number>();
    const hosts = new Map<string, number>();
    for (const r of art.rows) {
      const li = r.lnk?.linkInfo;
      if (li?.driveSerial) {
        const k = `${li.driveSerial}|${li.volumeLabel}|${li.driveType}`;
        vols.set(k, (vols.get(k) ?? 0) + 1);
      }
      const m = r.lnk?.tracker?.machineId;
      if (m) machines.set(m, (machines.get(m) ?? 0) + 1);
      const hn = r.dest?.hostName;
      if (hn) hosts.set(hn, (hosts.get(hn) ?? 0) + 1);
    }
    const volBox = card('Volumes and machines',
      h('div', { class: 'sub' }, 'Volume serial numbers from LinkInfo, machine IDs from tracker blocks, host names from DestList entries.'),
      h('ul', { class: 'flist' },
        [...vols.entries()].sort((a, b) => b[1] - a[1]).map(([k, n]) => {
          const [serial, label, type] = k.split('|');
          return h('li', {}, link(`${serial}${label ? ` · "${label}"` : ''} · ${type}`, () => this.filterBy('serial', serial)), h('span', { class: 'muted' }, ` ${plural(n, 'shortcut')}`));
        }),
        [...machines.entries()].sort((a, b) => b[1] - a[1]).map(([m, n]) => h('li', {}, 'Machine ID ', link(m, () => this.filterBy('machine', m)), h('span', { class: 'muted' }, ` ${plural(n, 'tracker block')}`))),
        [...hosts.entries()].sort((a, b) => b[1] - a[1]).map(([m, n]) => h('li', {}, 'DestList host ', link(m, () => this.filterBy('host', m)), h('span', { class: 'muted' }, ` ${plural(n, 'entry').replace('entrys', 'entries')}`)))));

    const look: HTMLElement[] = [];
    const lookItem = (label: string, n: number, fn?: () => void) => look.push(h('li', {}, n && fn ? link(label, fn) : h('span', {}, label), h('span', { class: 'muted' }, ` ${fmtInt(n)}`)));
    const emptyF = files.filter((f) => f.empty);
    const errF = files.filter((f) => f.error);
    const noStream = autoRows.filter((r) => r.dest && !r.bytes.length).length;
    const noEntry = autoRows.filter((r) => !r.dest).length;
    const warned = files.filter((f) => (f.auto && (f.auto.warnings.length || f.auto.cfbWarnings.length)) || f.custom?.warnings.length).length
      + art.rows.filter((r) => r.lnk?.warnings.length).length;
    lookItem('Files with no data (0 bytes, all zeros, empty jump list)', emptyF.length, () => this.go({ kind: 'files' }, { text: '', cols: [{ col: 'status', op: 'starts', value: 'No data' }] }));
    lookItem('Files not parsed', errF.length, () => this.go({ kind: 'files' }, { text: '', cols: [{ col: 'status', op: 'starts', value: 'Not parsed' }] }));
    lookItem('DestList entries with no LNK stream', noStream, () => this.filterBy('note', 'No stream', 'contains'));
    lookItem('LNK streams with no DestList entry', noEntry, () => this.filterBy('note', 'No DestList entry', 'contains'));
    lookItem('Files or shortcuts with parser warnings', warned, () => this.filterBy('note', 'Warning', 'contains'));
    const lookBox = card('Needs a look', h('div', { class: 'sub' }, 'Counts only. Click one to list them.'), h('ul', { class: 'flist' }, look));

    const apps = autoF.concat(custF).filter((f) => f.rows.length).sort((a, b) => b.rows.length - a.rows.length);
    const appBox = card('Jump lists by AppID',
      h('div', { class: 'sub' }, 'The file name of a jump list is the application ID. Shortcuts inside each, most first.'),
      apps.length ? h('ul', { class: 'flist' }, apps.slice(0, 25).map((f) => h('li', {},
        link(`${f.appId || f.file.name} (${f.kind === 'auto' ? 'automatic' : 'custom'})`, () => this.go({ kind: 'file', idx: f.idx })),
        h('span', { class: 'muted' }, ` ${fmtInt(f.rows.length)}`)))) : h('p', { class: 'muted' }, 'None.'));

    return h('div', { class: 'dash' },
      tzBanner(new Set(recent.length ? ['utc'] : [])) ?? h('span'),
      summary,
      h('div', { class: 'dgrid g2' }, recentBox, lookBox, volBox, appBox));
  }

  // ---------- data tab ----------

  private dataTab(): HTMLElement {
    return h('main', { class: 'body pf-explorer' }, this.side(), this.content());
  }

  private side(): HTMLElement {
    const art = this.art!;
    const v = this.view;
    const side = h('aside', { class: 'side', 'aria-label': 'Views' });
    const btn = (on: boolean, label: string, n: number, fn: () => void, warn = false) => h('li', {}, h('button', { type: 'button', class: `bm pf-item${on ? ' selected' : ''}${warn ? ' warn' : ''}`, onclick: fn },
      h('span', { class: 'pf-name' }, label), h('span', { class: 'n' }, fmtInt(n))));
    side.append(
      h('h2', {}, 'Views'),
      h('ul', { class: 'bm-list' },
        btn(v.kind === 'all' || v.kind === 'item', 'All shortcuts', art.rows.length, () => this.go({ kind: 'all' })),
        btn(v.kind === 'files' || v.kind === 'file', 'Loaded files', art.files.length, () => this.go({ kind: 'files' }))),
      h('h2', {}, 'Jump lists'));
    const ul = h('ul', { class: 'bm-list pf-files' });
    for (const f of art.files.filter((x) => x.kind !== 'lnk')) {
      const on = v.kind === 'file' && v.idx === f.idx;
      ul.append(h('li', {}, h('button', {
        type: 'button', class: `bm pf-item${on ? ' selected' : ''}${f.error || f.empty ? ' warn' : ''}`, title: f.file.path,
        onclick: () => this.go({ kind: 'file', idx: f.idx }),
      }, h('span', { class: 'pf-name mono' }, `${f.appId || f.file.name}${f.kind === 'custom' ? ' (custom)' : ''}`), h('span', { class: 'n' }, f.empty ? '–' : fmtInt(f.rows.length)))));
    }
    side.append(ul);
    if (v.kind === 'file') queueMicrotask(() => side.querySelector('.pf-files .selected')?.scrollIntoView({ block: 'nearest' }));
    return side;
  }

  private content(): HTMLElement {
    const c = h('section', { class: 'content' });
    const v = this.view;
    if (v.kind === 'item') {
      const r = this.art!.rows[v.id];
      if (r) c.append(...this.itemView(r, v.sub));
    } else if (v.kind === 'file') {
      const f = this.art!.files[v.idx];
      if (f) c.append(...this.fileView(f));
    } else if (v.kind === 'files') c.append(...this.tableView(this.filesTable()));
    else c.append(...this.tableView(this.allTable()));
    return c;
  }

  private allColumns(): Column[] {
    return [
      { key: 'source', label: 'Source' },
      { key: 'target', label: 'Target path', mono: true },
      { key: 'args', label: 'Arguments', mono: true },
      { key: 'lastused', label: 'Last used, DestList (UTC)', mono: true },
      { key: 'pinned', label: 'Pinned' },
      { key: 'count', label: 'Access count' },
      { key: 'created', label: 'Target created (UTC)', mono: true },
      { key: 'modified', label: 'Target modified (UTC)', mono: true },
      { key: 'accessed', label: 'Target accessed (UTC)', mono: true },
      { key: 'size', label: 'Target size' },
      { key: 'attr', label: 'Target attributes' },
      { key: 'drive', label: 'Drive type' },
      { key: 'serial', label: 'Volume serial', mono: true },
      { key: 'label', label: 'Volume label' },
      { key: 'net', label: 'Network share', mono: true },
      { key: 'machine', label: 'Machine ID', mono: true },
      { key: 'mac', label: 'MAC (file droid)', mono: true },
      { key: 'droidtime', label: 'File droid time (UTC)', mono: true },
      { key: 'host', label: 'DestList host', mono: true },
      { key: 'appid', label: 'AppID', mono: true },
      { key: 'category', label: 'Category' },
      { key: 'file', label: 'File', mono: true },
      { key: 'entry', label: 'Entry' },
      { key: 'name', label: 'Description' },
      { key: 'rel', label: 'Relative path', mono: true },
      { key: 'workdir', label: 'Working directory', mono: true },
      { key: 'icon', label: 'Icon location', mono: true },
      { key: 'idpath', label: 'ID list path', mono: true },
      { key: 'note', label: 'Note' },
      { key: 'sha', label: 'SHA-256 of file', mono: true },
    ];
  }

  private allTable(): GTable {
    const rows: GRow[] = this.art!.rows.map((r) => {
      const f = this.fileOf(r);
      const l = r.lnk;
      const li = l?.linkInfo;
      const t = l?.tracker;
      const notes: string[] = [];
      if (r.error) notes.push(r.error);
      if (r.source === 'Automatic' && !r.dest) notes.push('No DestList entry for this stream');
      if (l?.warnings.length) notes.push(`Warning: ${l.warnings.join(' ')}`);
      const cells: Record<string, string> = {
        source: SOURCE_TEXT[r.source], appid: f.appId,
        file: r.source === 'Automatic' ? `${f.file.name} · stream ${r.streamName}` : f.file.name,
        entry: r.dest ? String(r.dest.entryNumber) : '',
        target: this.target(r), args: l?.arguments ?? '',
        lastused: r.dest?.lastUsed ?? '', pinned: r.dest ? (r.dest.pinStatus >= 0 ? 'Yes' : 'No') : '',
        count: r.dest?.accessCount !== undefined ? String(r.dest.accessCount) : '',
        created: l?.created ?? '', modified: l?.modified ?? '', accessed: l?.accessed ?? '',
        size: l && (l.fileSize || l.created || l.modified) ? String(l.fileSize) : '',
        attr: l ? attrText(l.attributes) : '',
        drive: li?.driveType ?? '', serial: li?.driveSerial ?? '', label: li?.volumeLabel ?? '',
        net: li?.netName ?? '', machine: t?.machineId ?? '', mac: t?.fileDroidMac ?? '', droidtime: t?.fileDroidTime ?? '',
        host: r.dest?.hostName ?? '', category: r.category ?? '',
        name: l?.name ?? '', rel: l?.relativePath ?? '', workdir: l?.workingDir ?? '', icon: l?.iconLocation ?? '',
        idpath: l?.idListPath ?? '', note: notes.join(' · '), sha: f.sha256,
      };
      return { key: String(r.id), cells, open: () => this.go({ kind: 'item', id: r.id, sub: 'overview' }), tone: r.error || !l ? 'warn' as const : undefined };
    });
    return {
      id: 'all', title: 'All shortcuts', subtitle: `${fmtInt(rows.length)} rows · one per .lnk file, DestList entry or custom jump list shortcut`,
      notes: ['Click a row to open the shortcut with all its structures.', 'Target path: LinkInfo local path (or network share) when present, else the path built from the shell items.'],
      columns: this.allColumns(), rows,
    };
  }

  private filesTable(): GTable {
    const columns: Column[] = [
      { key: 'file', label: 'File', mono: true },
      { key: 'kind', label: 'Kind' },
      { key: 'appid', label: 'AppID', mono: true },
      { key: 'status', label: 'Status' },
      { key: 'shortcuts', label: 'Shortcuts' },
      { key: 'ver', label: 'DestList version' },
      { key: 'pinned', label: 'Pinned (header)' },
      { key: 'size', label: 'Size' },
      { key: 'path', label: 'Path as loaded', mono: true },
      { key: 'sha', label: 'SHA-256', mono: true },
    ];
    const rows: GRow[] = this.art!.files.map((f) => {
      const warn = (f.auto?.warnings.length ?? 0) + (f.auto?.cfbWarnings.length ?? 0) + (f.custom?.warnings.length ?? 0);
      const status = f.empty ? `No data: ${f.empty}` : f.error ? `Not parsed: ${f.error}` : warn ? `Parsed, ${plural(warn, 'warning')}` : 'Parsed';
      return {
        key: String(f.idx),
        cells: {
          file: f.file.name, kind: KIND_TEXT[f.kind], appid: f.appId, status,
          shortcuts: f.empty ? '' : String(f.rows.length), ver: f.auto?.header ? String(f.auto.header.version) : '',
          pinned: f.auto?.header ? String(f.auto.header.pinned) : '', size: String(f.file.size), path: f.file.path, sha: f.sha256,
        },
        open: () => (f.kind === 'lnk' && f.rows.length ? this.go({ kind: 'item', id: f.rows[0], sub: 'overview' }) : this.go({ kind: 'file', idx: f.idx })),
        tone: f.empty || f.error || warn ? 'warn' as const : undefined,
      };
    });
    return { id: 'files', title: 'Loaded files', subtitle: `${plural(rows.length, 'file')} claimed by this parser`, notes: ['Files with no data (0 bytes, all zeros, or an empty jump list) are listed so nothing disappears.'], columns, rows };
  }

  // ----- one jump list file -----

  private fileView(f: JlFile): HTMLElement[] {
    const out: HTMLElement[] = [h('div', { class: 'pathbar' }, h('h1', {}, f.appId || f.file.name), h('div', { class: 'sub' }, ...reveal(`${KIND_TEXT[f.kind]} · ${f.file.path}`)))];
    const kv = (pairs: [string, string | (string | Node)[]][]) => h('table', { class: 'mini' }, h('tbody', {}, pairs.filter(([, v]) => (Array.isArray(v) ? v.length : v !== '')).map(([k, v]) => h('tr', {}, h('td', { class: 'muted' }, k), h('td', { class: 'mono wrap' }, ...(Array.isArray(v) ? v : reveal(v)))))));
    const boxes: HTMLElement[] = [];
    boxes.push(h('div', { class: 'dbox' }, h('h3', {}, 'File'), kv([
      ['Name', f.file.name], ['Size', `${fmtInt(f.file.size)} bytes`], ['SHA-256', f.sha256],
      ['Status', f.empty ? `No data: ${f.empty}` : f.error ? `Not parsed: ${f.error}` : 'Parsed'],
    ])));
    const a = f.auto;
    if (a) {
      const hd = a.header;
      if (hd) boxes.push(h('div', { class: 'dbox' }, h('h3', {}, 'DestList header'), kv([
        ['Version', `${hd.version}${hd.version === 6 ? ' (Windows 11; layout from the samples, not publicly documented)' : ''}`],
        ['Entries', String(hd.entries)], ['Pinned entries', String(hd.pinned)],
        ['Last entry number', String(hd.lastEntryNumber)], ['Last revision number', String(hd.lastRevision)],
        ['Unknown (offset 12, float)', String(hd.unknownFloat)],
      ])));
      boxes.push(h('div', { class: 'dbox' }, h('h3', {}, 'Streams in the compound file'),
        h('ul', { class: 'flist' }, a.streams.map((s) => h('li', { class: 'mono' }, s.name, h('span', { class: 'muted' }, ` ${fmtInt(s.size)} bytes`))))));
      if (a.storeProps.length) boxes.push(h('div', { class: 'dbox' }, h('h3', {}, 'DestListPropertyStore'), this.propsTable(a.storeProps)));
      const w = [...a.cfbWarnings, ...a.warnings, ...a.orphanStreams.map((s) => `Stream ${s} has no DestList entry`), ...a.missingStreams.map((n) => `DestList entry ${n} has no stream`)];
      if (w.length) boxes.push(h('div', { class: 'dbox' }, h('h3', {}, 'Warnings'), h('ul', { class: 'notes' }, w.map((x) => h('li', { class: 'warn' }, x)))));
    }
    const c = f.custom;
    if (c && !c.empty) {
      boxes.push(h('div', { class: 'dbox' }, h('h3', {}, 'Categories'), h('ul', { class: 'flist' }, c.categories.length ? c.categories.map((x) => h('li', {}, x.label, h('span', { class: 'muted' }, x.type === 1 ? ' (shortcuts kept by Windows, not in this file)' : ` ${plural(x.entries, 'shortcut')}`))) : [h('li', { class: 'muted' }, 'No categories.')])));
      if (c.warnings.length) boxes.push(h('div', { class: 'dbox' }, h('h3', {}, 'Warnings'), h('ul', { class: 'notes' }, c.warnings.map((x) => h('li', { class: 'warn' }, x)))));
    }
    out.push(h('div', { class: 'dash' }, h('div', { class: 'dgrid g2' }, boxes)));
    if (f.rows.length) {
      out.push(h('h2', { class: 'subhead' }, `Shortcuts in this file (${fmtInt(f.rows.length)})`));
      const t = this.allTable();
      const keep = new Set(f.rows.map(String));
      out.push(...this.tableView({ ...t, title: '', subtitle: undefined, notes: undefined, rows: t.rows.filter((r) => keep.has(r.key)) }, true));
    }
    return out;
  }

  // ----- one shortcut -----

  private itemView(r: ShortcutRow, sub: Sub): HTMLElement[] {
    const l = r.lnk;
    const out: HTMLElement[] = [h('div', { class: 'pathbar' }, h('h1', {}, ...reveal(this.target(r) || this.rowName(r))), h('div', { class: 'sub' }, ...reveal(`${SOURCE_TEXT[r.source]} · ${this.rowName(r)}`)))];
    const subs: [Sub, string, number | null][] = [['overview', 'Overview', null]];
    if (l?.idList.length) subs.push(['shell', 'Shell items', l.idList.length]);
    const nProps = (l?.props.length ?? 0) + (r.dest?.props.length ?? 0);
    if (nProps) subs.push(['props', 'Properties', nProps]);
    if (l?.extra.length) subs.push(['extra', 'Extra blocks', l.extra.length]);
    if (r.bytes.length) subs.push(['hex', 'Hex', null]);
    out.push(h('div', { class: 'cats' }, subs.map(([id, label, n]) => h('button', {
      type: 'button', class: `cat-chip${sub === id ? ' on' : ''}`, onclick: () => this.go({ kind: 'item', id: r.id, sub: id }),
    }, label, n === null ? null : h('b', {}, fmtInt(n))))));
    if (sub === 'shell' && l) out.push(this.shellView(r));
    else if (sub === 'props') out.push(this.propsView(r));
    else if (sub === 'extra' && l) out.push(this.extraView(r));
    else if (sub === 'hex') out.push(this.hexView(r));
    else out.push(this.overview(r));
    return out;
  }

  private kv(pairs: [string, string | (string | Node)[]][]): HTMLElement {
    return h('table', { class: 'mini' }, h('tbody', {}, pairs.filter(([, v]) => (Array.isArray(v) ? v.length : v !== '')).map(([k, v]) => h('tr', {}, h('td', { class: 'muted' }, k), h('td', { class: 'mono wrap' }, ...(Array.isArray(v) ? v : reveal(v)))))));
  }

  private overview(r: ShortcutRow): HTMLElement {
    const l = r.lnk;
    const f = this.fileOf(r);
    const utc = (s: string | undefined): (string | Node)[] => (s ? [s, tzChip('utc')] : []);
    const boxes: HTMLElement[] = [];
    const zones = new Set<'utc'>();
    if (!l) {
      boxes.push(h('div', { class: 'dbox' }, h('h3', {}, 'Shortcut'), h('p', { class: 'warn' }, r.error || 'No shortcut data.')));
    } else {
      if (l.created || l.modified || l.accessed || l.tracker?.fileDroidTime) zones.add('utc');
      boxes.push(h('div', { class: 'dbox' }, h('h3', {}, 'Target'), this.kv([
        ['Target path', l.targetPath], ['Arguments', l.arguments], ['Working directory', l.workingDir], ['Relative path', l.relativePath],
        ['Description', l.name], ['Icon location', l.iconLocation], ['Icon index', l.iconIndex ? String(l.iconIndex) : ''],
        ['Environment path', l.envPath], ['Known folder', l.knownFolder], ['ID list path', l.idListPath],
        ['Show command', l.showCommand], ['Hot key', l.hotKey],
      ])));
      boxes.push(h('div', { class: 'dbox' }, h('h3', {}, 'Header (target file)'), this.kv([
        ['Target created', utc(l.created)], ['Target modified', utc(l.modified)], ['Target accessed', utc(l.accessed)],
        ['Target size', l.fileSize || l.created ? `${fmtInt(l.fileSize)} bytes` : ''], ['Target attributes', attrText(l.attributes)],
        ['Link flags', `${l.flagNames.join(', ')} (0x${l.flags.toString(16).toUpperCase().padStart(8, '0')})`],
      ])));
      const li = l.linkInfo;
      if (li) boxes.push(h('div', { class: 'dbox' }, h('h3', {}, 'LinkInfo'), this.kv([
        ['Local base path', li.localBasePath], ['Common path suffix', li.commonPathSuffix], ['Drive type', li.driveType],
        ['Volume serial', li.driveSerial], ['Volume label', li.volumeLabel], ['Network share', li.netName], ['Device name', li.deviceName],
        ['Network provider type', li.netProviderType],
      ]), h('p', { class: 'muted' }, 'ANSI text in this block is read as Windows-1252 (Western). The file does not record its code page.')));
      const t = l.tracker;
      if (t) boxes.push(h('div', { class: 'dbox' }, h('h3', {}, 'Tracker'), this.kv([
        ['Machine ID', t.machineId], ['Volume droid', t.volumeDroid], ['File droid', t.fileDroid],
        ['File droid time (from UUID)', utc(t.fileDroidTime)], ['File droid MAC (from UUID)', t.fileDroidMac],
        ['Birth volume droid', t.birthVolumeDroid], ['Birth file droid', t.birthFileDroid],
        ['Birth droid time (from UUID)', utc(t.birthFileDroidTime)], ['Birth droid MAC (from UUID)', t.birthFileDroidMac],
      ]), h('p', { class: 'sub' }, 'Droid times and MAC addresses are read from version 1 UUIDs, which hold a UTC time and the network card address of the computer that made them.')));
      if (l.warnings.length) boxes.push(h('div', { class: 'dbox' }, h('h3', {}, 'Warnings'), h('ul', { class: 'notes' }, l.warnings.map((w) => h('li', { class: 'warn' }, w)))));
    }
    const d = r.dest;
    if (d) {
      zones.add('utc');
      boxes.push(h('div', { class: 'dbox' }, h('h3', {}, 'DestList entry'), this.kv([
        ['Path', d.path], ['Last used', utc(d.lastUsed)], ['Pinned', d.pinStatus >= 0 ? `Yes (position ${d.pinStatus})` : 'No'],
        ['Access count', d.accessCount !== undefined ? String(d.accessCount) : ''], ['Entry number', `${d.entryNumber} (stream "${d.streamName}")`],
        ['Host name', d.hostName], ['Volume droid', d.volumeDroid], ['File droid', d.fileDroid],
        ['File droid time (from UUID)', utc(d.fileDroidTime)], ['File droid MAC (from UUID)', d.fileDroidMac],
        ['Birth volume droid', d.birthVolumeDroid], ['Birth file droid', d.birthFileDroid],
        ['Checksum', d.checksum], ['Unknown (offset 92)', String(d.unknown92)], ['Unknown (offset 96, float)', String(d.unknownFloat96)],
        ['Unknown (offset 112)', d.unknown112 !== undefined ? String(d.unknown112) : ''], ['Unknown (offset 120)', d.unknown120 ?? ''],
        ['Trailing data', d.trailingSize ? `${fmtInt(d.trailingSize)} bytes, ${plural(d.props.length, 'property')} (see Properties)`.replace('propertys', 'properties') : ''],
      ])));
    }
    if (r.category) boxes.push(h('div', { class: 'dbox' }, h('h3', {}, 'Custom jump list'), this.kv([['Category', r.category]])));
    boxes.push(h('div', { class: 'dbox' }, h('h3', {}, 'File'), this.kv([
      ['Loaded file', f.file.path], ['AppID', f.appId], ['Stream', r.streamName ?? ''], ['Shortcut bytes', r.bytes.length ? `${fmtInt(r.bytes.length)}` : ''],
      ['File SHA-256', f.sha256],
    ])));
    return h('div', { class: 'dash' }, tzBanner(zones) ?? h('span'), h('div', { class: 'dgrid g2' }, boxes));
  }

  private shellView(r: ShortcutRow): HTMLElement {
    const items = r.lnk!.idList;
    const hasFat = items.some((i) => i.fields.some(([k]) => k.includes('FAT')));
    return h('div', { class: 'dash' },
      tzBanner(new Set(hasFat ? ['none'] : [])) ?? h('span'),
      h('p', { class: 'sub' }, 'Shell items of the target ID list, in order. FAT dates have 2-second steps and no time zone; they are shown as stored.'),
      h('div', { class: 'dgrid g2' }, items.map((it) => h('div', { class: 'dbox' },
        h('h3', {}, `${it.index + 1}. ${it.kind}`),
        this.kv([
          ['Name', it.name], ['Type', `0x${it.type.toString(16).toUpperCase().padStart(2, '0')}`], ['Size', `${it.size} bytes`],
          ...it.fields.map(([k, v]): [string, string | (string | Node)[]] => (k.includes('FAT') ? [k.replace(/ \(FAT, no time zone\)/, ' (FAT)'), v ? [v, tzChip('none')] : ''] : [k, v])),
        ]),
        h('details', {}, h('summary', {}, 'Bytes'), h('pre', { class: 'hex' }, hexDump(it.bytes)))))));
  }

  private propsTable(props: PropValue[]): HTMLElement {
    return h('div', { class: 'table-wrap' }, h('table', { class: 'mini' },
      h('thead', {}, h('tr', {}, h('th', {}, 'Property'), h('th', {}, 'Format ID / ID'), h('th', {}, 'Type'), h('th', {}, 'Value'))),
      h('tbody', {}, props.map((p) => h('tr', {},
        h('td', {}, p.name || h('span', { class: 'muted' }, 'not named')),
        h('td', { class: 'mono small' }, `${p.fmtid} / ${p.id}`),
        h('td', { class: 'mono small' }, p.vtype),
        h('td', { class: 'mono wrap' }, ...reveal(p.value), p.utc && p.value ? tzChip('utc') : ''))))));
  }

  private propsView(r: ShortcutRow): HTMLElement {
    const parts: HTMLElement[] = [];
    const all = [...(r.lnk?.props ?? []), ...(r.dest?.props ?? [])];
    if (r.lnk?.props.length) parts.push(h('div', { class: 'dbox' }, h('h3', {}, 'Property store block (in the shortcut)'), this.propsTable(r.lnk.props)));
    if (r.dest?.props.length) parts.push(h('div', { class: 'dbox' }, h('h3', {}, 'DestList entry trailing data'), this.propsTable(r.dest.props)));
    return h('div', { class: 'dash' }, tzBanner(new Set(all.some((p) => p.utc && p.value) ? ['utc'] : [])) ?? h('span'),
      h('p', { class: 'sub' }, 'Values as stored. Names are given only for keys in Microsoft\'s property key list that we are sure of; the rest show their format ID and number.'),
      ...parts);
  }

  private extraView(r: ShortcutRow): HTMLElement {
    return h('div', { class: 'dash' }, h('div', { class: 'dgrid g2' }, r.lnk!.extra.map((b) => h('div', { class: 'dbox' },
      h('h3', {}, b.name),
      this.kv([['Signature', `0x${b.signature.toString(16).toUpperCase()}`], ['Offset', String(b.offset)], ['Size', `${b.size} bytes`], ...b.fields]),
      h('details', {}, h('summary', {}, 'Bytes'), h('pre', { class: 'hex' }, hexDump(r.bytes.subarray(b.offset, b.offset + b.size))))))));
  }

  private hexView(r: ShortcutRow): HTMLElement {
    const what = r.source === '.lnk' ? this.fileOf(r).file.name : r.source === 'Automatic' ? `stream ${r.streamName}` : 'shortcut inside the custom jump list';
    return h('div', { class: 'pf-hex' }, h('p', { class: 'muted small' }, `${what}: ${fmtInt(r.bytes.length)} bytes, as loaded.`), h('pre', { class: 'hex', 'aria-label': 'Hex view' }, hexDump(r.bytes)));
  }

  // ----- shared table view -----

  private tableView(t: GTable, embedded = false): HTMLElement[] {
    const out: HTMLElement[] = [];
    if (!embedded) out.push(h('div', { class: 'pathbar' }, h('h1', {}, t.title), t.subtitle ? h('div', { class: 'sub' }, t.subtitle) : null));
    if (t.notes?.length) out.push(h('ul', { class: 'notes' }, t.notes.map((n) => h('li', {}, n))));
    const probe: ResultTable = { title: '', columns: t.columns, rows: t.rows };
    const banner = tzBanner(tablesZones(probe));
    if (banner) out.push(banner);
    const section = h('div', { class: 'tsec' });
    section.append(filterBar({
      columns: t.columns.map((c) => ({ key: c.key, label: splitTz(c.label).text })),
      filters: this.filters,
      onApply: (f) => { this.filters = f; this.page = 0; this.render(); },
      extra: [h('span', { class: 'count' }), h('span', { class: 'pager' })],
    }));
    const wrap = h('div', { class: 'table-wrap full' });
    section.append(wrap);
    out.push(section);
    queueMicrotask(() => this.renderRows(t, wrap));
    return out;
  }

  private filtered(t: GTable): GRow[] {
    let rows = t.rows;
    const test = compileFilters(this.filters);
    if (test) rows = rows.filter((r) => test((k) => r.cells[k] ?? '', () => Object.values(r.cells).join('\u0001')));
    if (this.sort) {
      const { key, dir } = this.sort;
      rows = rows.slice().sort((a, b) => dir * cmp(a.cells[key] ?? '', b.cells[key] ?? ''));
    }
    return rows;
  }

  private renderRows(t: GTable, wrap: HTMLElement) {
    const rows = this.filtered(t);
    const pages = Math.max(1, Math.ceil(rows.length / PAGE));
    if (this.page >= pages) this.page = pages - 1;
    const slice = rows.slice(this.page * PAGE, (this.page + 1) * PAGE);
    clear(wrap);
    const redraw = () => this.renderRows(t, wrap);
    if (!t.rows.length) wrap.append(h('p', { class: 'empty' }, 'Nothing to show here.'));
    else if (!rows.length) wrap.append(h('p', { class: 'empty' }, 'No rows match the filters.'));
    else {
      const cols = t.columns.filter((c) => hasValues({ title: '', columns: t.columns, rows: t.rows }, c.key));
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
          }, tzLabel(col.label, col.tz), active ? (this.sort!.dir === 1 ? ' ▲' : ' ▼') : ''));
      })));
      const tbody = h('tbody');
      for (const r of slice) {
        const tr = h('tr', { class: r.tone ?? '' });
        if (r.open) {
          tr.classList.add('clickable');
          tr.tabIndex = 0;
          tr.addEventListener('click', r.open);
          tr.addEventListener('keydown', (e) => { if (e.key === 'Enter') r.open!(); });
        }
        for (const col of cols) {
          const v = r.cells[col.key] ?? '';
          tr.append(h('td', { class: `${col.mono ? 'mono' : ''}${WRAP_COLS.has(col.key) ? ' wrapcell' : ''}` }, ...reveal(v)));
        }
        tbody.append(tr);
      }
      // Show every value in full: long paths wrap inside the cell instead of being cut with "…".
      wrap.append(h('table', { class: 'fullcells' }, thead, tbody));
    }
    const section = wrap.parentElement;
    const count = section?.querySelector('.count');
    if (count) count.textContent = rows.length === t.rows.length ? `${fmtInt(t.rows.length)} rows` : `${fmtInt(rows.length)} of ${fmtInt(t.rows.length)} rows`;
    const pager = section?.querySelector('.pager');
    if (pager) {
      clear(pager);
      if (pages > 1) {
        pager.append(
          h('button', { type: 'button', class: 'btn small', disabled: this.page === 0, onclick: () => { this.page--; redraw(); } }, 'Previous'),
          h('span', { class: 'count' }, ` ${fmtInt(this.page * PAGE + 1)}–${fmtInt(Math.min(rows.length, (this.page + 1) * PAGE))} `),
          h('button', { type: 'button', class: 'btn small', disabled: this.page >= pages - 1, onclick: () => { this.page++; redraw(); } }, 'Next'),
        );
      }
    }
  }

  // ---------- welcome and status ----------

  private welcome(): HTMLElement {
    const c = this.plugin.card;
    return h('div', { class: `welcome tone-${c.tone}` },
      h('span', { class: 'card-icon big' }, pathIcon(c.icon, 34)),
      h('h1', {}, 'Open shortcuts and jump lists'),
      h('p', {}, 'Select a whole Recent folder (with its AutomaticDestinations and CustomDestinations folders), one of those folders, or loose .lnk and jump list files. Other files in the folder are left out.'),
      h('div', { class: 'dropzone' },
        h('div', { class: 'choices' },
          h('button', { type: 'button', class: 'btn primary big', onclick: () => this.folderInput.click() }, icon('folder', 18), 'Select a folder'),
          h('button', { type: 'button', class: 'btn big', onclick: () => this.fileInput.click() }, icon('file', 18), 'Select files')),
        h('span', { class: 'muted' }, 'or drop files anywhere on this page'),
        h('p', { class: 'muted' }, 'For .lnk files use Select a folder or drag and drop. With Select files, the Windows Open dialog hands the browser the file the shortcut points to, not the shortcut.'),
        h('div', { class: 'chips' }, c.accepts.map((x) => h('span', { class: 'chip' }, x)))),
      h('ul', { class: 'promises' },
        h('li', {}, 'Runs fully offline. The page blocks all network requests.'),
        h('li', {}, 'Evidence files are only read, never modified.'),
        h('li', {}, 'Times are shown as stored and never converted.')));
  }

  private renderStatus() {
    clear(this.statusBar);
    if (!networkBlocked()) this.statusBar.append(h('span', { class: 'warn' }, '● Network policy missing'));
    this.statusBar.append(h('span', {}, 'Read-only'));
    const art = this.art;
    if (!art) return;
    const failed = art.sources.filter((s) => s.unchanged === false);
    const v = this.view;
    const sel = this.tab === 'data' && v.kind === 'item' ? this.fileOf(art.rows[v.id]) : this.tab === 'data' && v.kind === 'file' ? art.files[v.idx] : undefined;
    if (sel) this.statusBar.append(h('span', { class: 'mono' }, `${sel.file.name} · SHA-256 ${sel.sha256.slice(0, 16)}…`));
    else this.statusBar.append(h('span', {}, `${fmtInt(art.sources.length)} files · SHA-256 per file`));
    if (failed.length) this.statusBar.append(h('span', { class: 'warn', title: failed.map((s) => s.file.path).join('\n') }, `CHECK FAILED: ${failed.length} file${failed.length === 1 ? '' : 's'} changed while being read`));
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
