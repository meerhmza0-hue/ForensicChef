import type { ArtifactPlugin, Bookmark, EvidenceFile, GotoRef, OpenedArtifact, ResultTable, Row, TreeNode } from '../core/plugin';
import { fromFile, loadEvidence } from '../core/loader';
import { clear, h, icon, pathIcon, reveal, showProgress } from './dom';
import { brandLink, networkBlocked } from './chrome';
import { themeToggle } from './theme';
import { hasValues, PROPERTY_COLUMN, splitTz, tablesZones, tzBanner, tzChip, tzLabel } from './tz';
import { hexDump } from './hexdump';
import { compileFilters, filterBar, noFilters, type Filters } from './filters';

const MAX_ROWS = 5000;
const CATEGORIES = ['SAM', 'SOFTWARE', 'SYSTEM', 'NTUSER', 'Other'];
const SECTION_ORDER = ['Accounts', 'Execution', 'Persistence', 'Files and folders', 'Devices', 'Network', 'Internet', 'Installed software', 'Security settings', 'System information'];
/** Hive colours come from CSS (--h0..--h7) so each theme picks readable shades. */
const HIVE_COLORS = [0, 1, 2, 3, 4, 5, 6, 7].map((i) => `var(--h${i})`);

type ViewKind = 'overview' | 'node' | 'bookmark' | 'search' | 'welcome';

interface TreeEntry {
  li: HTMLLIElement;
  row: HTMLDivElement;
  toggle?: HTMLButtonElement;
  kids?: HTMLUListElement;
  node: TreeNode;
  expanded: boolean;
  depth: number;
}

export class App {
  private plugins: ArtifactPlugin[];
  private plugin: ArtifactPlugin;
  /** Removes every window listener when the tool page is left. */
  private life = new AbortController();
  private artifacts: OpenedArtifact[] = [];
  private treeEls = new Map<string, Map<string, TreeEntry>>();
  private current: { kind: ViewKind; art?: OpenedArtifact; table?: ResultTable; key?: string } = { kind: 'welcome' };
  private selectedRowKey?: string;
  private sort: { key: string; dir: 1 | -1 } | null = null;
  private filters: Filters = noFilters();
  private findScope: 'all' | 'keys' | 'names' | 'data' = 'all';
  private hiddenCats = new Set<string>();
  /** Hive sections the examiner has opened. All start closed. */
  private openArts = new Set<string>();
  private bookmarksCollapsed = true;
  private bookmarkHead!: HTMLButtonElement;
  private toggleBar!: HTMLElement;

  // elements
  private root: HTMLElement;
  private side!: HTMLElement;
  private evidenceList!: HTMLElement;
  private bookmarkList!: HTMLElement;
  private content!: HTMLElement;
  private statusBar!: HTMLElement;
  private overlay!: HTMLElement;
  private fileInput!: HTMLInputElement;
  private folderInput!: HTMLInputElement;
  private busy!: HTMLElement;

  constructor(root: HTMLElement, plugin: ArtifactPlugin) {
    this.root = root;
    this.plugin = plugin;
    this.plugins = [plugin];
    this.build();
    this.renderContent();
    this.renderStatus();
  }

  /** True when evidence is loaded (leaving the page would drop it). */
  hasEvidence(): boolean {
    return this.artifacts.length > 0;
  }

  /** Tear down: drop listeners and every reference to loaded evidence. */
  destroy() {
    this.life.abort();
    this.artifacts = [];
    this.treeEls.clear();
    this.current = { kind: 'welcome' };
  }

  // ---------- layout ----------

  private build() {
    this.fileInput = h('input', { type: 'file', multiple: true, class: 'hidden', 'aria-hidden': 'true', tabindex: '-1' });
    this.folderInput = h('input', { type: 'file', class: 'hidden', 'aria-hidden': 'true', tabindex: '-1' });
    this.folderInput.setAttribute('webkitdirectory', '');
    this.folderInput.setAttribute('directory', '');
    this.fileInput.addEventListener('change', () => this.openFileList(this.fileInput.files, false));
    this.folderInput.addEventListener('change', () => this.openFileList(this.folderInput.files, true));

    const searchInput = h('input', { type: 'search', placeholder: 'Search hives. Enter', id: 'find', autocomplete: 'off' });
    const scopeSel = h('select', { class: 'find-scope', 'aria-label': 'Search in' },
      ([['all', 'All'], ['keys', 'Key names'], ['names', 'Value names'], ['data', 'Value data']] as const).map(([v, l]) => h('option', { value: v }, l)));
    scopeSel.addEventListener('change', () => { this.findScope = scopeSel.value as typeof this.findScope; });
    const searchForm = h(
      'form',
      { class: 'find', role: 'search', onsubmit: (e: Event) => { e.preventDefault(); this.runSearch(searchInput.value); } },
      h('label', { for: 'find' }, icon('search'), h('span', { class: 'sr' }, 'Find')),
      scopeSel,
      searchInput,
    );

    const header = h(
      'header',
      { class: 'top' },
      brandLink(),
      h('nav', { class: 'crumb', 'aria-label': 'Breadcrumb' }, h('a', { href: '#/' }, 'All tools'), ' / ', h('span', { 'aria-current': 'page' }, this.plugin.card.title)),
      h('div', { class: 'grow' }),
      searchForm,
      h('button', { type: 'button', class: 'btn', onclick: () => this.fileInput.click() }, icon('file'), 'Open files'),
      h('button', { type: 'button', class: 'btn', onclick: () => this.folderInput.click() }, icon('folder'), 'Open folder'),
      themeToggle(),
    );

    this.evidenceList = h('div', { class: 'evidence' });
    this.bookmarkList = h('div', { class: 'bookmarks' });
    this.toggleBar = h('div', { class: 'cat-toggles', role: 'group', 'aria-label': 'Show hive types' });
    this.side = h(
      'nav',
      { class: 'side', 'aria-label': 'Evidence' },
      h('h2', {}, 'Hive types'),
      this.toggleBar,
      h('h2', {}, 'Loaded hives'),
      this.evidenceList,
      (this.bookmarkHead = h('button', {
        type: 'button',
        class: 'sec-head',
        'aria-expanded': 'false',
        onclick: () => {
          this.bookmarksCollapsed = !this.bookmarksCollapsed;
          this.applyBookmarkCollapse();
        },
      }, h('span', { class: 'chev' }, icon('chevron')), icon('bookmark'), 'Bookmarks')),
      this.bookmarkList,
    );
    this.content = h('section', { class: 'content', 'aria-live': 'polite' });
    this.statusBar = h('footer', { class: 'status' });
    this.busy = h('div', { class: 'busy hidden', role: 'status' });
    this.overlay = h('div', { class: 'drop hidden' }, h('div', {}, 'Drop hive files or a registry folder'), h('small', {}, 'Files are read in this browser only'));

    this.root.append(header, h('main', { class: 'body' }, this.side, this.content), this.statusBar, this.overlay, this.busy, this.fileInput, this.folderInput);
    this.renderSide();

    // Drag and drop of files and folders.
    let depth = 0;
    const signal = this.life.signal;
    window.addEventListener('dragenter', (e) => { e.preventDefault(); depth++; this.overlay.classList.remove('hidden'); }, { signal });
    window.addEventListener('dragleave', () => { depth = Math.max(0, depth - 1); if (!depth) this.overlay.classList.add('hidden'); }, { signal });
    window.addEventListener('dragover', (e) => e.preventDefault(), { signal });
    window.addEventListener('drop', (e) => {
      e.preventDefault();
      depth = 0;
      this.overlay.classList.add('hidden');
      if (e.dataTransfer) this.openDrop(e.dataTransfer);
    }, { signal });
  }

  // ---------- loading ----------

  private async openFileList(list: FileList | null, folder: boolean) {
    if (!list || !list.length) return;
    const files = Array.from(list).map((f) => fromFile(f));
    await this.openEvidence(files, folder ? 'folder' : 'files');
    this.fileInput.value = '';
    this.folderInput.value = '';
  }

  private async openDrop(dt: DataTransfer) {
    const entries = Array.from(dt.items)
      .map((i) => (i as DataTransferItem & { webkitGetAsEntry?: () => FileSystemEntry | null }).webkitGetAsEntry?.())
      .filter((x): x is FileSystemEntry => !!x);
    let files: EvidenceFile[];
    if (entries.length) {
      files = [];
      for (const en of entries) await collectEntry(en, '', files);
    } else {
      files = Array.from(dt.files).map((f) => fromFile(f));
    }
    await this.openEvidence(files, 'drop');
  }

  private async openEvidence(files: EvidenceFile[], how: string) {
    this.setBusy(`Reading ${files.length} file${files.length === 1 ? '' : 's'}…`);
    try {
      const res = await loadEvidence(this.plugins, files, (m, f) => this.setBusy(m, f));
      if (this.life.signal.aborted) return;
      this.artifacts.push(...res.opened);
      this.renderSide();
      if (res.opened.length) this.showOverview(res.opened[0]);
      // Only problems and skipped files get a pop-up; a successful open shows nothing.
      const issues: string[] = [];
      if (res.skipped.length) issues.push(`${res.skipped.length} other file${res.skipped.length === 1 ? '' : 's'} skipped`);
      if (res.errors.length) issues.push(`${res.errors.length} failed: ${res.errors.map((e) => `${e.file.name} (${e.message})`).join('; ')}`);
      if (issues.length) this.toast(issues.join(' · '), 'warn');
    } finally {
      this.setBusy('');
      this.renderStatus();
    }
  }

  /** Show a step description with a progress bar (indeterminate when no fraction is given). */
  private setBusy(msg: string, fraction?: number) {
    showProgress(this.busy, msg, fraction);
  }

  private toast(msg: string, tone: 'ok' | 'warn') {
    const t = h('div', { class: `toast ${tone}`, role: 'status' }, msg);
    this.root.append(t);
    setTimeout(() => t.remove(), 8000);
  }

  // ---------- side bar ----------

  private visibleArtifacts(): OpenedArtifact[] {
    return this.artifacts.filter((a) => !this.hiddenCats.has(a.category || 'Other'));
  }

  private renderToggles() {
    clear(this.toggleBar);
    for (const cat of CATEGORIES) {
      const n = this.artifacts.filter((a) => (a.category || 'Other') === cat).length;
      const on = !this.hiddenCats.has(cat);
      this.toggleBar.append(
        h('button', {
          type: 'button',
          class: `cat${on ? ' on' : ''}`,
          'aria-pressed': String(on),
          disabled: n === 0,
          title: n ? `${on ? 'Hide' : 'Show'} ${cat} hives` : `No ${cat} hives loaded`,
          onclick: () => {
            if (on) this.hiddenCats.add(cat);
            else this.hiddenCats.delete(cat);
            const art = this.current.art;
            if (art && this.hiddenCats.has(art.category || 'Other')) this.show('welcome', undefined, undefined);
            this.renderSide();
          },
        }, h('span', { class: 'dot' }), cat === 'NTUSER' ? 'NTUSER' : cat, h('span', { class: 'n' }, `${n}`)),
      );
    }
  }

  private renderSide() {
    this.renderToggles();
    clear(this.evidenceList);
    clear(this.bookmarkList);
    if (!this.artifacts.length) {
      this.evidenceList.append(h('p', { class: 'muted' }, 'No evidence loaded.'));
      this.bookmarkList.append(h('p', { class: 'muted' }, 'Bookmarks appear for SAM, SYSTEM, SOFTWARE and NTUSER.DAT.'));
      return;
    }
    const shown = this.visibleArtifacts();
    if (!shown.length) this.evidenceList.append(h('p', { class: 'muted' }, 'All loaded hive types are hidden. Switch a type on above.'));
    for (const art of shown) {
      const color = this.colorOf(art);
      const map = new Map<string, TreeEntry>();
      this.treeEls.set(art.id, map);
      const collapsed = !this.openArts.has(art.id);
      const ul = h('ul', { class: 'tree', role: 'tree' });
      for (const n of art.roots()) ul.append(this.treeItem(art, n, 0, map));
      const body = h('div', { class: `art-body${collapsed ? ' hidden' : ''}` }, ul);
      const head = h(
        'button',
        { type: 'button', class: 'art-head', 'aria-expanded': String(!collapsed), title: art.sources.map((x) => x.file.path).join('\n') },
        h('span', { class: `chev${collapsed ? '' : ' open'}` }, icon('chevron')),
        h('span', { class: 'swatch', 'aria-hidden': 'true' }),
        h('span', { class: 'art-title' }, art.title),
      );
      head.addEventListener('click', () => {
        const open = !this.openArts.has(art.id);
        if (open) this.openArts.add(art.id);
        else this.openArts.delete(art.id);
        body.classList.toggle('hidden', !open);
        head.setAttribute('aria-expanded', String(open));
        head.querySelector('.chev')!.classList.toggle('open', open);
      });
      const info = h('button', { type: 'button', class: 'art-info', title: 'Files, hashes and hive details', 'aria-label': `Files and hashes for ${art.title}`, onclick: () => this.showOverview(art) }, icon('info'));
      const headRow = h('div', { class: 'art-row' }, head, info);
      const section = h('div', { class: 'art', 'data-art': art.id }, headRow, body);
      section.style.setProperty('--hive', color);
      this.evidenceList.append(section);

      const bms = art.bookmarks();
      if (bms.length) {
        // Bookmarks are listed under section headings, in the order sections first appear.
        const sections = new Map<string, Bookmark[]>();
        for (const b of bms) {
          const s = b.section || 'Other';
          sections.set(s, [...(sections.get(s) || []), b]);
        }
        const order = [...SECTION_ORDER.filter((s) => sections.has(s)), ...[...sections.keys()].filter((s) => !SECTION_ORDER.includes(s))];
        const group = h('div', { class: 'bm-group' }, h('div', { class: 'bm-head' }, h('span', { class: 'swatch', 'aria-hidden': 'true' }), art.title));
        for (const s of order) {
          const list = h('ul', { class: 'bm-list' });
          for (const b of sections.get(s)!) {
            list.append(
              h('li', {}, h('button', { type: 'button', class: 'bm', 'data-bm': `${art.id}:${b.id}`, title: b.description, onclick: () => this.showBookmark(art, b.id) }, b.label)),
            );
          }
          group.append(h('div', { class: 'bm-section' }, s), list);
        }
        group.style.setProperty('--hive', color);
        this.bookmarkList.append(group);
      }
    }
    if (!this.bookmarkList.childElementCount) {
      this.bookmarkList.append(h('p', { class: 'muted' }, 'Bookmarks appear for SAM, SYSTEM, SOFTWARE and NTUSER.DAT.'));
    }
    this.applyBookmarkCollapse();
    this.highlight();
  }

  private colorOf(art: OpenedArtifact): string {
    return HIVE_COLORS[this.artifacts.indexOf(art) % HIVE_COLORS.length];
  }

  private applyBookmarkCollapse() {
    this.bookmarkList.classList.toggle('hidden', this.bookmarksCollapsed);
    this.bookmarkHead.setAttribute('aria-expanded', String(!this.bookmarksCollapsed));
    this.bookmarkHead.querySelector('.chev')!.classList.toggle('open', !this.bookmarksCollapsed);
  }

  /** Make sure a hive's section is open (used when jumping to a key). */
  private expandArt(art: OpenedArtifact) {
    if (this.openArts.has(art.id)) return;
    this.openArts.add(art.id);
    const sec = this.side.querySelector(`[data-art="${art.id}"]`);
    sec?.querySelector('.art-body')?.classList.remove('hidden');
    sec?.querySelector('.art-head')?.setAttribute('aria-expanded', 'true');
    sec?.querySelector('.art-head .chev')?.classList.add('open');
  }

  private treeItem(art: OpenedArtifact, node: TreeNode, depth: number, map: Map<string, TreeEntry>): HTMLLIElement {
    const li = h('li', { role: 'treeitem' });
    const row = h('div', { class: `node${node.tone ? ' ' + node.tone : ''}`, 'data-id': node.id });
    row.style.paddingLeft = `${8 + depth * 14}px`;
    const entry: TreeEntry = { li, row, node, expanded: false, depth };
    if (node.hasChildren) {
      entry.toggle = h('button', { type: 'button', class: 'tw', 'aria-label': `Expand ${node.label}`, onclick: () => this.toggle(art, entry) }, icon('chevron'));
      row.append(entry.toggle);
    } else {
      row.append(h('span', { class: 'tw-space' }));
    }
    row.append(
      h('button', { type: 'button', class: 'label', title: node.hint ? `Last write ${node.hint} UTC` : node.label, onclick: () => this.showNode(art, node.id) }, reveal(node.label)),
    );
    li.append(row);
    map.set(node.id, entry);
    return li;
  }

  private toggle(art: OpenedArtifact, e: TreeEntry, force?: boolean) {
    const want = force ?? !e.expanded;
    if (want === e.expanded) return;
    e.expanded = want;
    e.toggle?.classList.toggle('open', want);
    e.li.setAttribute('aria-expanded', String(want));
    if (want) {
      if (!e.kids) {
        e.kids = h('ul', { role: 'group' });
        const map = this.treeEls.get(art.id)!;
        const kids = e.node.children();
        for (const k of kids) e.kids.append(this.treeItem(art, k, e.depth + 1, map));
        e.li.append(e.kids);
      }
      e.kids.classList.remove('hidden');
    } else {
      e.kids?.classList.add('hidden');
    }
  }

  private highlight() {
    this.side.querySelectorAll('.selected').forEach((x) => x.classList.remove('selected'));
    const c = this.current;
    if (!c.art) return;
    if (c.kind === 'node' && c.key) this.treeEls.get(c.art.id)?.get(c.key)?.row.classList.add('selected');
    if (c.kind === 'overview') this.side.querySelector(`[data-art="${c.art.id}"] .art-info`)?.classList.add('selected');
    if (c.kind === 'bookmark') this.side.querySelector(`[data-bm="${c.art.id}:${c.key}"]`)?.classList.add('selected');
  }

  // ---------- views ----------

  private show(kind: ViewKind, art: OpenedArtifact | undefined, table: ResultTable | undefined, key?: string, rowKey?: string) {
    this.current = { kind, art, table, key };
    this.selectedRowKey = rowKey;
    this.sort = null;
    this.filters = noFilters();
    this.renderContent();
    this.renderStatus();
    this.highlight();
  }

  private showOverview(art: OpenedArtifact) {
    const rows: Row[] = [];
    for (const s of art.sources) {
      rows.push({
        key: s.file.path,
        cells: {
          file: s.file.path,
          role: s.role,
          size: `${s.file.size.toLocaleString()} bytes`,
          load: s.sha256AtLoad,
          check: s.sha256AtCheck || '',
          result: s.unchanged === false ? 'CHANGED after parsing' : '',
        },
        tone: s.unchanged === false ? 'warn' : undefined,
      });
    }
    const info = art.info?.() || [];
    this.show('overview', art, {
      title: art.title,
      subtitle: art.subtitle,
      notes: [
        'Evidence is read into this browser’s memory only. Nothing is written back to the files and nothing is sent over the network.',
        'Each file was hashed when loaded, then read again from disk after parsing and hashed a second time.',
      ],
      columns: [
        { key: 'file', label: 'File' },
        { key: 'role', label: 'Role' },
        { key: 'size', label: 'Size' },
        { key: 'load', label: 'SHA-256 at load', mono: true },
        { key: 'check', label: 'SHA-256 after parse', mono: true },
        // Only shown when a file changed while it was being read.
        ...(art.sources.some((x) => x.unchanged === false) ? [{ key: 'result', label: 'Result' }] : []),
      ],
      rows: [
        ...rows,
        ...info.map(([k, v], i) => ({ key: `info${i}`, cells: { file: k, role: '', size: '', load: v, check: '', result: '' } })),
      ],
    });
  }

  private showNode(art: OpenedArtifact, nodeId: string, rowKey?: string) {
    const node = art.findNode(nodeId);
    if (!node) return;
    this.show('node', art, node.table(), nodeId, rowKey);
  }

  private showBookmark(art: OpenedArtifact, id: string) {
    const b = art.bookmarks().find((x) => x.id === id);
    if (!b) return;
    const t = b.run();
    t.notes = [b.description, ...(t.notes || [])];
    this.show('bookmark', art, t, id);
  }

  private runSearch(q: string) {
    q = q.trim();
    if (!q) return;
    if (!this.artifacts.length) {
      this.toast('Open evidence first, then search.', 'warn');
      return;
    }
    const rows: Row[] = [];
    let i = 0;
    for (const art of this.visibleArtifacts()) {
      for (const hit of art.search(q, 500, this.findScope)) {
        rows.push({ key: String(i++), cells: { hive: art.title, where: hit.where, match: hit.match }, goto: hit.goto });
      }
    }
    this.show('search', undefined, {
      title: `Search: "${q}"${this.findScope === 'all' ? '' : ` in ${{ keys: 'key names', names: 'value names', data: 'value data' }[this.findScope]}`}`,
      subtitle: `${rows.length} result${rows.length === 1 ? '' : 's'}${rows.length >= 500 ? ' (first 500 per hive)' : ''}`,
      notes: [`Searches ${{ all: 'key names, value names and string data', keys: 'key names', names: 'value names', data: 'string value data' }[this.findScope]} in the hive types switched on. Click a result to open it in the tree.`],
      columns: [
        { key: 'hive', label: 'Hive' },
        { key: 'where', label: 'Location', mono: true },
        { key: 'match', label: 'Match' },
      ],
      rows,
    });
  }

  private goto(ref: GotoRef) {
    const art = this.artifacts.find((a) => a.id === ref.artifactId);
    if (!art) return;
    this.expandArt(art);
    const map = this.treeEls.get(art.id)!;
    const path = art.pathTo(ref.nodeId);
    for (const id of path.slice(0, -1)) {
      const e = map.get(id);
      if (e) this.toggle(art, e, true);
    }
    this.showNode(art, ref.nodeId, ref.rowKey);
    map.get(ref.nodeId)?.row.scrollIntoView({ block: 'nearest' });
  }

  private setView(art: OpenedArtifact, id: string) {
    art.setView?.(id);
    this.renderSide();
    this.showOverview(art);
  }

  // ---------- content pane ----------

  private visibleRows(t: ResultTable): Row[] {
    let rows = t.rows;
    const test = compileFilters(this.filters);
    if (test) rows = rows.filter((r) => test((k) => r.cells[k] ?? '', () => Object.values(r.cells).join('\u0001')));
    if (this.sort) {
      const { key, dir } = this.sort;
      rows = rows.slice().sort((a, b) => dir * (a.cells[key] || '').localeCompare(b.cells[key] || '', undefined, { numeric: true }));
    }
    return rows;
  }

  private renderContent() {
    clear(this.content);
    const t = this.current.table;
    if (this.current.kind === 'welcome' || !t) {
      this.content.append(this.welcome());
      return;
    }
    const rows = this.visibleRows(t);
    const head = h(
      'div',
      { class: 'pathbar' },
      h('h1', {}, t.title),
      t.subtitle ? h('div', { class: 'sub' }, reveal(t.subtitle)) : null,
    );
    const notes = t.notes?.length ? h('ul', { class: 'notes' }, t.notes.map((n) => h('li', {}, n))) : null;
    const zones = tablesZones(t);
    if (this.current.kind === 'node') zones.add('utc'); // key last write in the path bar
    const banner = tzBanner(zones);
    const tools = filterBar({
      columns: t.columns.map((c) => ({ key: c.key, label: splitTz(c.label).text })),
      filters: this.filters,
      onApply: (f) => { this.filters = f; this.renderContent(); },
      extra: [h('span', { class: 'count' }, this.countText(rows.length, t.rows.length))],
    });

    const tableWrap = h('div', { class: 'table-wrap' }, this.renderTable(t, rows));
    const details = h('div', { class: 'details' });
    const hexPane = h('pre', { class: 'hex', 'aria-label': 'Hex view' });
    const bottom = h('div', { class: 'bottom' }, h('div', { class: 'pane' }, h('h3', {}, 'Decoded'), details), h('div', { class: 'pane' }, h('h3', {}, 'Hex'), hexPane));
    this.content.append(head, notes || '', banner || '', tools, tableWrap, bottom);
    this.renderSelection(t);
    const sel = this.content.querySelector('tr.sel');
    sel?.scrollIntoView({ block: 'nearest' });
  }

  private countText(shown: number, total: number) {
    const capped = Math.min(shown, MAX_ROWS);
    const base = shown === total ? `${total} rows` : `${shown} of ${total} rows`;
    return shown > MAX_ROWS ? `${base} (showing first ${capped})` : base;
  }

  private renderTableOnly() {
    const t = this.current.table;
    if (!t) return;
    const rows = this.visibleRows(t);
    const wrap = this.content.querySelector('.table-wrap');
    if (wrap) {
      clear(wrap);
      wrap.append(this.renderTable(t, rows));
    }
    const count = this.content.querySelector('.count');
    if (count) count.textContent = this.countText(rows.length, t.rows.length);
  }

  private renderTable(t: ResultTable, rows: Row[]): HTMLElement {
    if (!t.rows.length) return h('p', { class: 'empty' }, 'Nothing to show here.');
    const thead = h(
      'thead',
      {},
      h(
        'tr',
        {},
        t.columns.map((c) => {
          const active = this.sort?.key === c.key;
          return h(
            'th',
            { scope: 'col', 'aria-sort': active ? (this.sort!.dir === 1 ? 'ascending' : 'descending') : undefined },
            h('button', {
              type: 'button',
              onclick: () => {
                this.sort = active && this.sort!.dir === 1 ? { key: c.key, dir: -1 } : active ? null : { key: c.key, dir: 1 };
                this.renderTableOnly();
              },
            }, hasValues(t, c.key) ? tzLabel(c.label, c.tz) : splitTz(c.label).text, active ? (this.sort!.dir === 1 ? ' ▲' : ' ▼') : ''),
          );
        }),
      ),
    );
    const tbody = h('tbody');
    for (const r of rows.slice(0, MAX_ROWS)) {
      const tr = h('tr', { class: [r.tone || '', r.key === this.selectedRowKey ? 'sel' : ''].join(' ').trim(), tabindex: '0' });
      tr.addEventListener('click', () => this.selectRow(t, r));
      tr.addEventListener('dblclick', () => r.goto && this.goto(r.goto));
      tr.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') r.goto && this.current.kind !== 'node' ? this.goto(r.goto) : this.selectRow(t, r);
      });
      for (const c of t.columns) {
        const v = r.cells[c.key] ?? '';
        if (c.key === PROPERTY_COLUMN) {
          const p = splitTz(v);
          tr.append(h('td', {}, reveal(p.text), p.tz ? tzChip(p.tz) : null));
          continue;
        }
        const ctz = v ? r.cellTz?.[c.key] : undefined;
        tr.append(h('td', { class: c.mono ? 'mono' : '', title: v.length > 60 ? v : undefined }, reveal(v), ctz ? tzChip(ctz) : null));
      }
      tbody.append(tr);
    }
    return h('table', {}, thead, tbody);
  }

  private selectRow(t: ResultTable, r: Row) {
    this.selectedRowKey = r.key;
    this.content.querySelectorAll('tr.sel').forEach((x) => x.classList.remove('sel'));
    const rows = this.content.querySelectorAll('tbody tr');
    const idx = this.visibleRows(t).slice(0, MAX_ROWS).indexOf(r);
    rows[idx]?.classList.add('sel');
    this.renderSelection(t);
  }

  private renderSelection(t: ResultTable) {
    const details = this.content.querySelector('.details');
    const hexPane = this.content.querySelector('.hex');
    if (!details || !hexPane) return;
    clear(details);
    hexPane.textContent = '';
    const r = t.rows.find((x) => x.key === this.selectedRowKey);
    if (!r) {
      details.append(h('p', { class: 'muted' }, 'Select a row to see it decoded.'));
      return;
    }
    const pairs: [string, string][] = r.details || t.columns.map((c) => [c.label, r.cells[c.key] ?? '']);
    const tzOf = new Map(t.columns.map((c) => [c.label, r.cellTz?.[c.key] ?? c.tz]));
    const dl = h('dl');
    for (const [k, v] of pairs) dl.append(h('dt', {}, v ? tzLabel(k, tzOf.get(k)) : splitTz(k).text), h('dd', {}, reveal(v)));
    details.append(dl);
    if (r.goto && this.current.kind !== 'node') {
      const ref = r.goto;
      details.append(h('button', { type: 'button', class: 'btn small', onclick: () => this.goto(ref) }, 'Open key in tree'));
    }
    hexPane.textContent = r.bytes ? hexDump(r.bytes) : 'No raw bytes for this row.';
    if (r.slack?.length) {
      hexPane.textContent += `\n\nSlack (not part of the value): ${r.slack.length} bytes after the data, up to the end of its cell. It may hold older data.\n${hexDump(r.slack)}`;
    }
  }

  private welcome(): HTMLElement {
    const c = this.plugin.card;
    return h(
      'div',
      { class: `welcome tone-${c.tone}` },
      h('span', { class: 'card-icon big' }, pathIcon(c.icon, 34)),
      h('h1', {}, 'Open registry evidence'),
      h('p', {}, 'Load SAM, SYSTEM, SOFTWARE or NTUSER.DAT hives. Add their .LOG1 and .LOG2 files, or open the whole folder, and transaction logs are applied in memory automatically.'),
      h(
        'div',
        { class: 'dropzone' },
        h(
          'div',
          { class: 'choices' },
          h('button', { type: 'button', class: 'btn primary big', onclick: () => this.fileInput.click() }, icon('file', 18), 'Select hive files'),
          h('button', { type: 'button', class: 'btn big', onclick: () => this.folderInput.click() }, icon('folder', 18), 'Select a folder'),
        ),
        h('span', { class: 'muted' }, 'or drop files or a folder anywhere on this page'),
        h('div', { class: 'chips' }, c.accepts.map((x) => h('span', { class: 'chip' }, x))),
      ),
      h(
        'ul',
        { class: 'promises' },
        h('li', {}, 'Runs fully offline. The page blocks all network requests.'),
        h('li', {}, 'Evidence files are only read, never modified.'),
        h('li', {}, 'Every file is hashed (SHA-256) at load and re-checked after parsing.'),
      ),
    );
  }

  // ---------- status bar ----------

  private renderStatus() {
    clear(this.statusBar);
    const offline = networkBlocked();
    if (!offline) this.statusBar.append(h('span', { class: 'warn' }, '● Network policy missing'));
    this.statusBar.append(h('span', {}, 'Read-only'));
    const art = this.current.art;
    if (art) {
      const hive = art.sources[0];
      if (hive) {
        const ok = art.sources.every((s) => s.unchanged);
        this.statusBar.append(
          h('span', { class: `mono ${ok ? 'ok' : 'warn'}`, title: art.sources.map((s) => `${s.file.path}: ${s.sha256AtLoad}`).join('\n') },
            `SHA-256 ${hive.sha256AtLoad.slice(0, 16)}…${ok ? '' : ' · CHECK FAILED'}`),
        );
      }
      for (const s of art.status()) this.statusBar.append(h('span', { class: s.tone || '' }, s.label));
      if (art.views && art.views.length > 1) {
        const sel = h('select', { 'aria-label': 'Hive source' });
        for (const v of art.views) {
          const o = h('option', { value: v.id }, v.label);
          if (v.id === art.activeView) o.selected = true;
          sel.append(o);
        }
        sel.addEventListener('change', () => this.setView(art, sel.value));
        this.statusBar.append(h('label', { class: 'view' }, 'Source ', sel));
      }
    }
  }

}

/** Walk a dropped folder recursively. */
async function collectEntry(entry: FileSystemEntry, prefix: string, out: EvidenceFile[]): Promise<void> {
  const path = prefix ? `${prefix}/${entry.name}` : entry.name;
  if (entry.isFile) {
    const file = await new Promise<File>((res, rej) => (entry as FileSystemFileEntry).file(res, rej));
    out.push(fromFile(file, path));
  } else if (entry.isDirectory) {
    const reader = (entry as FileSystemDirectoryEntry).createReader();
    for (;;) {
      const batch = await new Promise<FileSystemEntry[]>((res, rej) => reader.readEntries(res, rej));
      if (!batch.length) break;
      for (const e of batch) await collectEntry(e, path, out);
    }
  }
}

