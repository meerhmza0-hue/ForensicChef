import type { ArtifactPlugin, Column, EvidenceFile, ResultTable } from '../core/plugin';
import { fromFile, loadEvidence } from '../core/loader';
import { sha256Hex } from '../core/hash';
import { clear, h, icon, pathIcon, reveal, showProgress } from './dom';
import { brandLink, networkBlocked } from './chrome';
import { themeToggle } from './theme';
import { hasValues, splitTz, tablesZones, tzBanner, tzChip, tzLabel } from './tz';
import { compileFilters, filterBar, noFilters, type Filters } from './filters';
import { hexDump } from './hexdump';
import { downloadName, recycleBinFiles, rStatus, type RbItem, type RecycleBinArtifact, type RFileEntry } from '../plugins/recyclebin';
import { baseName } from '../plugins/recyclebin/ifile';
import { buildZip } from '../plugins/recyclebin/zip';

/**
 * Recycle Bin tool page (john's pick, 2026-12-04: layout A, Dashboard and
 * Data). The Data tab lists every item; a row opens the item with its $I
 * record, its $R content (with downloads) and the $I bytes.
 *
 * Downloads are the one export john allowed here: the $R bytes, unchanged,
 * built in memory and handed to the browser as a local blob. The bytes are
 * hashed again before download and must equal the hash taken at load.
 */

const PAGE = 500;
type Tab = 'dashboard' | 'data';
type Sub = 'overview' | 'content' | 'hex';
type View = { kind: 'all' } | { kind: 'item'; id: number; sub: Sub };

interface GRow { key: string; cells: Record<string, string>; open?: () => void; tone?: 'warn' }
interface GTable { id: string; title: string; subtitle?: string; notes?: string[]; columns: Column[]; rows: GRow[] }

const fmtInt = (n: number | bigint) => n.toLocaleString('en-US');
const plural = (n: number, w: string) => `${fmtInt(n)} ${w}${n === 1 ? '' : 's'}`;
const STATUS_TEXT = { found: 'Found', missing: 'No $R loaded', empty: 'Empty $R (0 bytes)', 'no-i': 'No $I loaded' } as const;
const EMPTY_LABEL = 'Empty (0 bytes), nothing to parse';

export class RecycleBinApp {
  private life = new AbortController();
  private art?: RecycleBinArtifact;
  /** Every SID folder name seen in what was opened, including ones with no items. */
  private sids: string[] = [];
  private tab: Tab = 'dashboard';
  private view: View = { kind: 'all' };
  private filters: Filters = noFilters();
  private sort: { key: string; dir: 1 | -1 } | null = null;
  private page = 0;
  private listFilter = '';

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
        if (list && list.length) await this.open(Array.from(list).map((f) => fromFile(f)));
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
    this.tabBar = h('nav', { class: 'srum-tabs', role: 'tablist', 'aria-label': 'Recycle Bin views' });
    this.body = h('div', { class: 'srum-content pf-body', 'aria-live': 'polite' });
    this.statusBar = h('footer', { class: 'status' });
    this.busy = h('div', { class: 'busy hidden', role: 'status' });
    this.overlay = h('div', { class: 'drop hidden' }, h('div', {}, 'Drop $I / $R files'), h('small', {}, 'Files are read in this browser only'));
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

  private async open(files: EvidenceFile[]) {
    showProgress(this.busy, `Checking ${fmtInt(files.length)} file${files.length === 1 ? '' : 's'}…`);
    await new Promise((r) => setTimeout(r, 30));
    try {
      // $I30 index files, desktop.ini and anything else that is not a $I/$R item are left out (john, 2026-12-04).
      const rb = recycleBinFiles(files);
      if (!rb.length) {
        this.toast('No $I or $R files found in what was opened.');
        return;
      }
      const sids = new Set<string>();
      for (const f of files) for (const s of f.path.split(/[\\/]/)) if (/^S-1-\d+(-\d+)*$/i.test(s)) sids.add(s);
      const res = await loadEvidence([this.plugin], rb, (m, f) => showProgress(this.busy, m, f));
      if (this.life.signal.aborted) return;
      if (res.errors.length) this.toast(`Could not open: ${res.errors.map((e) => e.message).join('; ')}`);
      const art = res.opened[0] as RecycleBinArtifact | undefined;
      if (art) {
        this.art = art;
        this.sids = [...new Set([...sids, ...art.sids])].sort();
        this.tab = 'dashboard';
        this.view = art.items.length === 1 ? { kind: 'item', id: 0, sub: 'overview' } : { kind: 'all' };
        this.resetTable();
        this.listFilter = '';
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

  private itemName(x: RbItem): string {
    return x.i ? baseName(x.i.path) || x.i.path : x.rName ?? `$I${x.suffix}`;
  }

  // ---------- dashboard ----------

  private dashboard(): HTMLElement {
    const art = this.art!;
    const items = art.items;
    const card = (title: string, ...body: (Node | string | null)[]) => h('div', { class: 'dbox' }, h('h3', {}, title), ...body);
    const link = (label: string, fn: () => void, title?: string) => h('button', { type: 'button', class: 'linkish', title: title ?? '', onclick: fn }, label);
    const openItem = (x: RbItem) => this.go({ kind: 'item', id: x.id, sub: 'overview' });
    const filterBy = (col: string, value: string, op: 'is' | 'contains' = 'is') => this.go({ kind: 'all' }, { text: '', cols: [{ col, op, value }] });

    const withI = items.filter((x) => x.iFile);
    const parsed = withI.filter((x) => x.i);
    const emptyI = withI.filter((x) => x.iFile!.size === 0);
    const badI = withI.filter((x) => !x.i && x.iFile!.size > 0);
    const found = items.filter((x) => rStatus(x) === 'found');
    const missing = items.filter((x) => rStatus(x) === 'missing');
    const noI = items.filter((x) => rStatus(x) === 'no-i');
    const emptyR = items.filter((x) => x.rName && x.rSize === 0);
    const sizeDiff = items.filter((x) => x.i && x.rName && x.rSize > 0 && BigInt(x.rSize) !== x.i.size);
    const versions = [...new Set(parsed.map((x) => x.i!.version))].sort();

    const summary = h('div', { class: 'dgrid g4' },
      card('$I files', h('div', { class: 'big' }, link(fmtInt(withI.length), () => this.go({ kind: 'all' }))),
        h('div', { class: 'sub' }, `${fmtInt(parsed.length)} parsed · ${fmtInt(emptyI.length)} empty (0 bytes)${badI.length ? ` · ${fmtInt(badI.length)} not parsed` : ''}`)),
      card('$R content found', h('div', { class: 'big' }, fmtInt(found.length)),
        h('div', { class: 'sub' }, `${plural(found.filter((x) => x.rKind === 'file').length, 'file')} · ${plural(found.filter((x) => x.rKind === 'folder').length, 'folder')}, ready to download`)),
      card('Not paired', h('div', { class: 'big' }, fmtInt(missing.length + noI.length)),
        h('div', { class: 'sub' }, `${fmtInt(missing.length)} $I with no $R loaded · ${fmtInt(noI.length)} $R with no $I loaded`)),
      card('Format version', h('div', { class: 'big' }, versions.join(', ') || '–'),
        h('div', { class: 'sub' }, versions.map((v) => (v === 1 ? '1: Windows Vista to 8.1' : '2: Windows 10 and 11')).join(' · ') || 'No $I parsed')),
    );

    const recent = parsed.filter((x) => x.deleted).sort((a, b) => (a.deleted < b.deleted ? 1 : a.deleted > b.deleted ? -1 : 0));
    const recentBox = card('Most recent deletions',
      recent.length ? h('table', { class: 'mini fixed' },
        h('colgroup', {}, h('col', { class: 'c-time' }), h('col', {}), h('col', { class: 'c-note' })),
        h('thead', {}, h('tr', {}, h('th', {}, 'Deleted', tzChip('utc')), h('th', {}, 'Original path'), h('th', {}, '$R'))),
        h('tbody', {}, recent.slice(0, 12).map((x) => h('tr', {},
          h('td', { class: 'mono' }, x.deleted),
          h('td', {}, link(x.i!.path, () => openItem(x), x.i!.path)),
          h('td', { class: 'muted' }, x.rKind === 'folder' ? 'folder' : rStatus(x) === 'found' ? 'file' : STATUS_TEXT[rStatus(x)]))))) : h('p', { class: 'muted' }, 'No deletion times stored.'),
      recent.length > 12 ? h('div', { class: 'sub' }, `and ${fmtInt(recent.length - 12)} more (sort Deleted in the Data tab).`) : null);

    const perSid = new Map<string, number>(this.sids.map((s) => [s, 0]));
    for (const x of items) perSid.set(x.sid, (perSid.get(x.sid) ?? 0) + 1);
    const sidBox = card('By user (SID folder)',
      h('div', { class: 'sub' }, 'Each user has their own folder in $Recycle.Bin, named by SID. Items = $I and $R pairs or singles.'),
      h('ul', { class: 'flist' }, [...perSid.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([sid, n]) => h('li', {},
        n ? link(sid || '(loaded without a SID folder)', () => filterBy('sid', sid)) : h('span', { class: 'mono' }, sid),
        h('span', { class: 'muted' }, ` ${fmtInt(n)} item${n === 1 ? '' : 's'}`)))));

    const look: HTMLElement[] = [];
    const lookItem = (label: string, list: RbItem[], col: string, value: string) => {
      look.push(h('li', {}, list.length ? link(label, () => filterBy(col, value, col === 'inote' ? 'contains' : 'is')) : h('span', {}, label), h('span', { class: 'muted' }, ` ${fmtInt(list.length)}`)));
    };
    lookItem('$I with no $R loaded', missing, 'status', STATUS_TEXT.missing);
    lookItem('$R with no $I loaded', noI, 'status', STATUS_TEXT['no-i']);
    lookItem('Empty (0 byte) $I files', emptyI, 'inote', 'Empty');
    lookItem('Empty (0 byte) $R files', emptyR, 'status', STATUS_TEXT.empty);
    lookItem('Size in $I differs from the $R loaded', sizeDiff, 'sizes', 'differ');
    if (badI.length) lookItem('$I files not parsed', badI, 'inote', 'Not parsed');
    const lookBox = card('Needs a look', h('div', { class: 'sub' }, 'Counts only. Click one to list the items.'), h('ul', { class: 'flist' }, look));

    const folders = new Map<string, RbItem[]>();
    for (const x of parsed) {
      const p = x.i!.path;
      const i = p.lastIndexOf('\\');
      const dir = i > 0 ? p.slice(0, i) : p;
      folders.set(dir, [...(folders.get(dir) ?? []), x]);
    }
    const locBox = card('Original locations',
      h('div', { class: 'sub' }, 'Folders the items were deleted from (from the $I paths), most items first.'),
      folders.size ? h('ul', { class: 'flist' }, [...folders.entries()].sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0])).slice(0, 30).map(([dir, xs]) => h('li', {},
        link(dir, () => filterBy('path', `${dir}\\`, 'contains'), dir), h('span', { class: 'muted' }, ` ${fmtInt(xs.length)}`)))) : h('p', { class: 'muted' }, 'None.'));

    return h('div', { class: 'dash' },
      tzBanner(new Set(recent.length ? ['utc'] : [])) ?? h('span'),
      summary,
      h('div', { class: 'dgrid g2' }, recentBox, lookBox, sidBox, locBox));
  }

  // ---------- data tab ----------

  private dataTab(): HTMLElement {
    return h('main', { class: 'body pf-explorer' }, this.side(), this.content());
  }

  private side(): HTMLElement {
    const art = this.art!;
    const side = h('aside', { class: 'side', 'aria-label': 'Recycle Bin items' });
    const v = this.view;
    side.append(
      h('h2', {}, 'Views'),
      h('ul', { class: 'bm-list' }, h('li', {}, h('button', { type: 'button', class: `bm pf-item${v.kind === 'all' ? ' selected' : ''}`, onclick: () => this.go({ kind: 'all' }) },
        h('span', { class: 'pf-name' }, 'All items'), h('span', { class: 'n' }, fmtInt(art.items.length))))),
      h('h2', {}, 'Items'));
    const input = h('input', { type: 'search', class: 'filter pf-find', placeholder: 'Find an item. Enter', 'aria-label': 'Find an item', value: this.listFilter });
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); this.listFilter = input.value; this.render(); } });
    input.addEventListener('search', () => { if (!input.value) { this.listFilter = ''; this.render(); } });
    side.append(h('div', { class: 'pf-findwrap' }, input));
    const needle = this.listFilter.trim().toLowerCase();
    const sorted = art.items.slice().sort((a, b) => (a.deleted < b.deleted ? 1 : a.deleted > b.deleted ? -1 : a.id - b.id));
    const shown = sorted.filter((x) => !needle || [this.itemName(x), x.i?.path ?? '', x.iFile?.name ?? '', x.rName ?? ''].some((s) => s.toLowerCase().includes(needle)));
    const ul = h('ul', { class: 'bm-list pf-files' });
    for (const x of shown) {
      const on = v.kind === 'item' && v.id === x.id;
      const st = rStatus(x);
      ul.append(h('li', {}, h('button', {
        type: 'button', class: `bm pf-item${on ? ' selected' : ''}${!x.i ? ' warn' : ''}`, title: x.i?.path ?? x.rName ?? '',
        onclick: () => this.go({ kind: 'item', id: x.id, sub: v.kind === 'item' ? v.sub : 'overview' }),
      }, h('span', { class: 'pf-name mono' }, this.itemName(x)), h('span', { class: 'n' }, x.rKind === 'folder' ? 'dir' : st === 'found' ? 'file' : st === 'no-i' ? '$R' : st === 'empty' ? '0 B' : '$I'))));
    }
    if (!shown.length) ul.append(h('li', { class: 'muted small' }, 'No items match.'));
    side.append(ul);
    if (v.kind === 'item') queueMicrotask(() => side.querySelector('.pf-files .selected')?.scrollIntoView({ block: 'nearest' }));
    return side;
  }

  private content(): HTMLElement {
    const c = h('section', { class: 'content' });
    const v = this.view;
    if (v.kind === 'item') {
      const x = this.art!.items[v.id];
      if (x) c.append(...this.itemView(x, v.sub));
      return c;
    }
    c.append(...this.tableView(this.allTable()));
    return c;
  }

  private allTable(): GTable {
    const cols: Column[] = [
      { key: 'item', label: 'Item', mono: true },
      { key: 'deleted', label: 'Deleted (UTC)', mono: true },
      { key: 'path', label: 'Original path', mono: true },
      { key: 'name', label: 'Original name', mono: true },
      { key: 'size', label: 'Size in $I' },
      { key: 'type', label: '$R type' },
      { key: 'rsize', label: '$R size loaded' },
      { key: 'sizes', label: 'Sizes' },
      { key: 'status', label: '$R status' },
      { key: 'ifile', label: '$I file', mono: true },
      { key: 'inote', label: '$I note' },
      { key: 'rfile', label: '$R name', mono: true },
      { key: 'ver', label: 'Version' },
      { key: 'sid', label: 'User SID', mono: true },
      { key: 'isha', label: 'SHA-256 of $I', mono: true },
    ];
    const rows: GRow[] = this.art!.items.map((x) => {
      const st = rStatus(x);
      const cells: Record<string, string> = {
        item: this.itemName(x), deleted: x.deleted, path: x.i?.path ?? '', name: x.i ? baseName(x.i.path) : '',
        size: x.i ? String(x.i.size) : '', type: x.rKind === 'folder' ? 'Folder' : x.rKind === 'file' ? 'File' : '',
        rsize: x.rName ? String(x.rSize) : '',
        sizes: x.i && x.rName && x.rSize > 0 ? (BigInt(x.rSize) === x.i.size ? 'same' : 'differ') : '',
        status: STATUS_TEXT[st], ifile: x.iFile?.name ?? '',
        inote: !x.iFile ? '' : x.iFile.size === 0 ? EMPTY_LABEL : x.iError ? `Not parsed: ${x.iError}` : x.i!.warnings.join(' '),
        rfile: x.rName ?? '', ver: x.i ? String(x.i.version) : '', sid: x.sid, isha: x.iSha ?? '',
      };
      return { key: String(x.id), cells, open: () => this.go({ kind: 'item', id: x.id, sub: 'overview' }), tone: !x.i || st !== 'found' || cells.sizes === 'differ' ? 'warn' as const : undefined };
    });
    return {
      id: 'all', title: 'All items', subtitle: `${fmtInt(rows.length)} items · one row per $I/$R pair, or per single $I or $R`,
      notes: ['Click a row to open the item and download its $R content.', 'Sizes: the size stored in the $I compared with the $R loaded (for a folder, the total of the files inside it that the browser could see).'],
      columns: cols, rows,
    };
  }

  // ----- one item -----

  private itemView(x: RbItem, sub: Sub): HTMLElement[] {
    const out: HTMLElement[] = [h('div', { class: 'pathbar' }, h('h1', {}, ...reveal(this.itemName(x))), h('div', { class: 'sub' }, ...reveal(x.i?.path ?? (x.rName ? `${x.rName} (no $I loaded, original path unknown)` : ''))))];
    const subs: [Sub, string, number | null][] = [['overview', 'Overview', null]];
    if (x.rKind === 'folder') subs.push(['content', '$R content', x.rFiles.length]);
    if (x.iFile && x.iFile.size) subs.push(['hex', '$I hex', null]);
    out.push(h('div', { class: 'cats' }, subs.map(([id, label, n]) => h('button', {
      type: 'button', class: `cat-chip${sub === id ? ' on' : ''}`, onclick: () => this.go({ kind: 'item', id: x.id, sub: id }),
    }, label, n === null ? null : h('b', {}, fmtInt(n))))));
    if (sub === 'content' && x.rKind === 'folder') out.push(this.contentBox(x, true));
    else if (sub === 'hex') out.push(this.hexView(x));
    else out.push(this.overview(x));
    return out;
  }

  private overview(x: RbItem): HTMLElement {
    const kv = (pairs: [string, (string | Node)[] | string][]) => h('table', { class: 'mini' }, h('tbody', {}, pairs.map(([k, v]) => h('tr', {}, h('td', { class: 'muted' }, k), h('td', { class: 'mono wrap' }, ...(Array.isArray(v) ? v : [v]))))));
    let iBox: HTMLElement;
    if (!x.iFile) iBox = h('div', { class: 'dbox' }, h('h3', {}, '$I record'), h('p', { class: 'muted' }, `No $I${x.suffix} was loaded, so the original path, size and deletion time are unknown.`));
    else if (x.iFile.size === 0) iBox = h('div', { class: 'dbox' }, h('h3', {}, '$I record'), h('p', { class: 'warn' }, `${x.iFile.name}: ${EMPTY_LABEL}.`));
    else if (!x.i) iBox = h('div', { class: 'dbox' }, h('h3', {}, '$I record'), h('p', { class: 'warn' }, `Not parsed: ${x.iError}`));
    else {
      const i = x.i;
      iBox = h('div', { class: 'dbox' }, h('h3', {}, '$I record'), kv([
        ['Original path', reveal(i.path)],
        ['Original size', `${fmtInt(i.size)} bytes`],
        ['Deleted', x.deleted ? [x.deleted, tzChip('utc')] : ''],
        ['Format version', i.version === 1 ? '1 (Windows Vista to 8.1)' : '2 (Windows 10 and 11)'],
        ...(i.pathChars !== undefined ? [['Stored path length', `${fmtInt(i.pathChars)} characters (with the closing NUL)`] as [string, string]] : []),
      ]), i.warnings.length ? h('ul', { class: 'notes' }, i.warnings.map((w) => h('li', { class: 'warn' }, w))) : null);
    }
    const files = kv([
      ...(x.iFile ? [['$I file', x.iFile.path] as [string, string], ['$I size', `${fmtInt(x.iFile.size)} bytes`] as [string, string], ['$I SHA-256', x.iSha ?? ''] as [string, string]] : []),
      ['User SID', x.sid],
    ]);
    return h('div', { class: 'dash' },
      tzBanner(new Set(x.deleted ? ['utc'] : [])) ?? h('span'),
      h('div', { class: 'dgrid g2' }, iBox, this.contentBox(x, false), h('div', { class: 'dbox' }, h('h3', {}, 'Files'), files)));
  }

  /** The $R box: what was found, with download buttons. */
  private contentBox(x: RbItem, full: boolean): HTMLElement {
    const box = h('div', { class: 'dbox rb-content' }, h('h3', {}, '$R content'));
    const msg = h('div', { class: 'sub rb-msg', role: 'status' });
    if (!x.rName) {
      box.append(h('p', { class: 'muted' }, `No $R${x.suffix} was loaded.`));
      return box;
    }
    const name = downloadName(x);
    if (x.rKind === 'file') {
      const f = x.rFiles[0];
      box.append(h('table', { class: 'mini' }, h('tbody', {},
        h('tr', {}, h('td', { class: 'muted' }, '$R file'), h('td', { class: 'mono wrap' }, f.file.path)),
        h('tr', {}, h('td', { class: 'muted' }, 'Size'), h('td', { class: 'mono' }, f.file.size ? `${fmtInt(f.file.size)} bytes` : 'Empty (0 bytes)')),
        h('tr', {}, h('td', { class: 'muted' }, 'SHA-256'), h('td', { class: 'mono wrap' }, f.sha256)))));
      if (f.file.size) box.append(h('div', { class: 'tools rb-dl' }, h('button', { type: 'button', class: 'btn primary', onclick: () => void this.downloadOne(f, name, msg) }, `Download as ${name}`)));
      else box.append(h('p', { class: 'warn' }, 'Empty (0 bytes), nothing to download.'));
      box.append(msg);
      return box;
    }
    const nonEmpty = x.rFiles.filter((f) => f.file.size > 0);
    box.append(h('p', { class: 'sub' }, `Folder ${x.rName}: ${fmtInt(x.rFiles.length)} file${x.rFiles.length === 1 ? '' : 's'}, ${fmtInt(x.rSize)} bytes in total. Empty folders inside it cannot be seen by the browser and are not listed.`));
    box.append(h('div', { class: 'tools rb-dl' }, h('button', { type: 'button', class: 'btn primary', disabled: !x.rFiles.length, onclick: () => void this.downloadZip(x, `${name}.zip`, msg) }, `Download folder as ${name}.zip`)));
    box.append(h('p', { class: 'sub' }, 'The zip is uncompressed (stored): each file inside is byte-for-byte the loaded file, with a CRC-32 to check it. Zip date fields are left empty; an unzip tool may show its own default date for them.'));
    box.append(msg);
    const list = full ? x.rFiles : x.rFiles.slice(0, 8);
    box.append(h('div', { class: 'table-wrap' }, h('table', { class: 'mini' },
      h('thead', {}, h('tr', {}, h('th', {}, 'File in the folder'), h('th', {}, 'Size'), full ? h('th', {}, 'SHA-256') : null, h('th', {}, ''))),
      h('tbody', {}, list.map((f) => h('tr', { class: f.file.size ? '' : 'warn' },
        h('td', { class: 'mono wrap' }, ...reveal(f.rel)),
        h('td', { class: 'mono' }, f.file.size ? fmtInt(f.file.size) : 'Empty (0 bytes)'),
        full ? h('td', { class: 'mono small' }, f.sha256) : null,
        h('td', {}, f.file.size ? h('button', { type: 'button', class: 'btn small', onclick: () => void this.downloadOne(f, f.rel.split('/').pop() || f.file.name, msg) }, 'Download') : null)))))));
    if (!full && x.rFiles.length > list.length) box.append(h('button', { type: 'button', class: 'linkish', onclick: () => this.go({ kind: 'item', id: x.id, sub: 'content' }) }, `Show all ${fmtInt(x.rFiles.length)} files`));
    if (!nonEmpty.length) box.append(h('p', { class: 'warn' }, 'Every file in this folder is empty (0 bytes).'));
    return box;
  }

  /** Read the file again and check it still has the hash taken at load. */
  private async verifiedBytes(f: RFileEntry): Promise<Uint8Array> {
    const bytes = await f.file.read();
    const sha = await sha256Hex(bytes);
    if (sha !== f.sha256) throw new Error(`${f.file.path} changed since it was loaded (SHA-256 differs). Nothing was downloaded.`);
    return bytes;
  }

  private save(parts: BlobPart[], name: string) {
    const url = URL.createObjectURL(new Blob(parts, { type: 'application/octet-stream' }));
    const a = h('a', { href: url, download: name, class: 'hidden' });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  }

  private async downloadOne(f: RFileEntry, name: string, msg: HTMLElement) {
    msg.className = 'sub rb-msg';
    msg.textContent = 'Reading and checking SHA-256…';
    try {
      const bytes = await this.verifiedBytes(f);
      this.save([bytes as BlobPart], name);
      msg.textContent = `Saved ${name}: ${fmtInt(bytes.length)} bytes, SHA-256 ${f.sha256} (same as the loaded $R file).`;
    } catch (e) {
      msg.className = 'sub rb-msg warn';
      msg.textContent = e instanceof Error ? e.message : String(e);
    }
  }

  private async downloadZip(x: RbItem, name: string, msg: HTMLElement) {
    msg.className = 'sub rb-msg';
    msg.textContent = 'Reading and checking SHA-256 of every file…';
    try {
      const root = name.replace(/\.zip$/i, '');
      const inputs = [];
      for (const f of x.rFiles) inputs.push({ name: `${root}/${f.rel}`, data: await this.verifiedBytes(f) });
      const parts = buildZip(inputs);
      this.save(parts as BlobPart[], name);
      msg.textContent = `Saved ${name}: ${fmtInt(inputs.length)} files, ${fmtInt(x.rSize)} bytes, every file's SHA-256 checked against the loaded file.`;
    } catch (e) {
      msg.className = 'sub rb-msg warn';
      msg.textContent = e instanceof Error ? e.message : String(e);
    }
  }

  private hexView(x: RbItem): HTMLElement {
    const box = h('div', { class: 'pf-hex' }, h('p', { class: 'muted' }, 'Reading…'));
    void this.art!.iBytes(x).then((b) => {
      clear(box);
      box.append(h('p', { class: 'muted small' }, `${x.iFile?.name}: ${fmtInt(b.length)} bytes, as loaded.`), h('pre', { class: 'hex', 'aria-label': 'Hex view' }, hexDump(b)));
    }).catch((err) => { clear(box); box.append(h('p', { class: 'warn' }, String(err))); });
    return box;
  }

  // ----- shared table view -----

  private tableView(t: GTable): HTMLElement[] {
    const out: HTMLElement[] = [h('div', { class: 'pathbar' }, h('h1', {}, t.title), t.subtitle ? h('div', { class: 'sub' }, t.subtitle) : null)];
    if (t.notes?.length) out.push(h('ul', { class: 'notes' }, t.notes.map((n) => h('li', {}, n))));
    const probe: ResultTable = { title: '', columns: t.columns, rows: t.rows };
    const banner = tzBanner(tablesZones(probe));
    if (banner) out.push(banner);
    out.push(filterBar({
      columns: t.columns.map((c) => ({ key: c.key, label: splitTz(c.label).text })),
      filters: this.filters,
      onApply: (f) => { this.filters = f; this.page = 0; this.render(); },
      extra: [h('span', { class: 'count' }), h('span', { class: 'pager' })],
    }));
    const wrap = h('div', { class: 'table-wrap full' });
    out.push(wrap);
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
          tr.append(h('td', { class: col.mono ? 'mono' : '', title: v.length > 60 ? v : undefined }, ...reveal(v)));
        }
        tbody.append(tr);
      }
      wrap.append(h('table', {}, thead, tbody));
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
      h('h1', {}, 'Open the Recycle Bin'),
      h('p', {}, 'Select a whole $Recycle.Bin folder, one user (SID) folder, or loose $I and $R files. $I30 index files and desktop.ini are left out.'),
      h('div', { class: 'dropzone' },
        h('div', { class: 'choices' },
          h('button', { type: 'button', class: 'btn primary big', onclick: () => this.folderInput.click() }, icon('folder', 18), 'Select a folder'),
          h('button', { type: 'button', class: 'btn big', onclick: () => this.fileInput.click() }, icon('file', 18), 'Select $I / $R files')),
        h('span', { class: 'muted' }, 'or drop files anywhere on this page'),
        h('div', { class: 'chips' }, c.accepts.map((x) => h('span', { class: 'chip' }, x)))),
      h('ul', { class: 'promises' },
        h('li', {}, 'Runs fully offline. The page blocks all network requests.'),
        h('li', {}, 'Evidence files are only read, never modified.'),
        h('li', {}, 'Downloads hand back the $R bytes unchanged, from this browser, after checking their SHA-256.'),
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
    const sel = this.tab === 'data' && v.kind === 'item' ? art.items[v.id] : undefined;
    if (sel?.iFile) this.statusBar.append(h('span', { class: 'mono' }, `${sel.iFile.name} · SHA-256 ${(sel.iSha ?? '').slice(0, 16)}…`));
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
