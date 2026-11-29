import type { ArtifactPlugin, Column, EvidenceFile, ResultTable } from '../core/plugin';
import { fromFile, loadEvidence } from '../core/loader';
import { filetimeToString } from '../core/time';
import { clear, h, icon, pathIcon, showProgress } from './dom';
import { brandLink, networkBlocked } from './chrome';
import { themeToggle } from './theme';
import { hasValues, splitTz, tablesZones, tzBanner, tzChip, tzLabel } from './tz';
import { compileFilters, filterBar, noFilters, type Filters } from './filters';
import { hexDump } from './hexdump';
import { prefetchFiles, type PfEntry, type PrefetchArtifact } from '../plugins/prefetch';
import { ranOnce, runFromUserFolders, runTimeline, sameName, toolHits } from '../plugins/prefetch/dashboard';
import type { PfParsed } from '../plugins/prefetch/scca';
import type { Macb } from '../plugins/prefetch/mftlookup';

/**
 * Prefetch tool page (john's pick, 2026-11-29): layout A's Dashboard tab,
 * and a Data tab laid out like the Explorer (option B): views and the list
 * of .pf files on the left, the selected one's record on the right.
 */

const PAGE = 500;
type Tab = 'dashboard' | 'data';
type Sub = 'overview' | 'loaded' | 'dirs' | 'refs' | 'hex';
type View =
  | { kind: 'all' }
  | { kind: 'timeline' }
  | { kind: 'volumes' }
  | { kind: 'errors' }
  | { kind: 'pf'; id: number; sub: Sub };

interface GRow { key: string; cells: Record<string, string>; open?: () => void; tone?: 'warn' }
interface GTable { id: string; title: string; subtitle?: string; notes?: string[]; columns: Column[]; rows: GRow[] }

const hex8 = (n: number) => n.toString(16).toUpperCase().padStart(8, '0');
const fmtInt = (n: number) => n.toLocaleString('en-US');
const RUN_LABELS = ['Last run (UTC)', 'Previous run 1 (UTC)', 'Previous run 2 (UTC)', 'Previous run 3 (UTC)', 'Previous run 4 (UTC)', 'Previous run 5 (UTC)', 'Previous run 6 (UTC)', 'Previous run 7 (UTC)'];
const slotName = (i: number) => (i === 0 ? 'Last run' : `Previous run ${i}`);

export class PrefetchApp {
  private life = new AbortController();
  private art?: PrefetchArtifact;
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
    this.tabBar = h('nav', { class: 'srum-tabs', role: 'tablist', 'aria-label': 'Prefetch views' });
    this.body = h('div', { class: 'srum-content pf-body', 'aria-live': 'polite' });
    this.statusBar = h('footer', { class: 'status' });
    this.busy = h('div', { class: 'busy hidden', role: 'status' });
    this.overlay = h('div', { class: 'drop hidden' }, h('div', {}, 'Drop .pf files'), h('small', {}, 'Files are read in this browser only'));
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

  private toast(msg: string) {
    const t = h('div', { class: 'toast warn', role: 'status' }, msg);
    this.root.append(t);
    setTimeout(() => t.remove(), 9000);
  }

  // ---------- loading ----------

  private async open(files: EvidenceFile[]) {
    showProgress(this.busy, `Checking ${fmtInt(files.length)} file${files.length === 1 ? '' : 's'}…`);
    await new Promise((r) => setTimeout(r, 30));
    try {
      // Files that are not Prefetch files (Layout.ini, .db, ReadyBoot …) are left out without a note (john, 2026-11-29).
      const { pf, mft } = await prefetchFiles(files);
      if (!pf.length) {
        this.toast(mft.length ? 'Open the .pf files together with the $MFT: the $MFT only adds their file system times.' : 'No Prefetch (.pf) files found in what was opened.');
        return;
      }
      const res = await loadEvidence([this.plugin], [...pf, ...mft.slice(0, 1)], (m, f) => showProgress(this.busy, m, f));
      if (mft.length > 1) this.toast(`${mft.length} $MFT files were opened; only ${mft[0].name} is used.`);
      if (this.life.signal.aborted) return;
      if (res.errors.length) this.toast(`Could not open: ${res.errors.map((e) => e.message).join('; ')}`);
      const art = res.opened[0] as PrefetchArtifact | undefined;
      if (art) {
        this.art = art;
        this.tab = 'dashboard';
        this.view = art.entries.length === 1 ? { kind: 'pf', id: 0, sub: 'overview' } : { kind: 'all' };
        this.resetTable();
        this.listFilter = '';
        const bad = art.entries.filter((e) => e.error).length;
        if (bad) this.toast(`${bad} file${bad === 1 ? '' : 's'} could not be parsed. See "Files not parsed" in the Data tab.`);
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

  private go(view: View) {
    this.tab = 'data';
    this.view = view;
    this.resetTable();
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

  // ---------- dashboard ----------

  private dashboard(): HTMLElement {
    const art = this.art!;
    const ok = art.entries.filter((e) => e.pf);
    const card = (title: string, ...body: (Node | string | null)[]) => h('div', { class: 'dbox' }, h('h3', {}, title), ...body);
    const link = (label: string, fn: () => void, title?: string) => h('button', { type: 'button', class: 'linkish', title: title ?? '', onclick: fn }, label);
    const openPf = (e: PfEntry) => this.go({ kind: 'pf', id: e.id, sub: 'overview' });

    const names = new Set(ok.map((e) => e.pf!.exeName));
    const totalRuns = ok.reduce((s, e) => s + e.pf!.runCount, 0);
    const versions = [...new Set(ok.map((e) => e.pf!.version))].sort((a, b) => a - b);
    const vols = new Set(ok.flatMap((e) => e.pf!.volumes.map((v) => `${v.devicePath}|${v.serial}`)));
    const timeline = runTimeline(ok);
    const once = ranOnce(ok);
    const errors = art.entries.length - ok.length;

    const summary = h('div', { class: 'dgrid g4' },
      card('.pf files', h('div', { class: 'big' }, link(fmtInt(art.entries.length), () => this.go({ kind: 'all' }))),
        h('div', { class: 'sub' }, errors ? h('button', { type: 'button', class: 'linkish warn', onclick: () => this.go({ kind: 'errors' }) }, `${errors} not parsed`) : `${fmtInt(names.size)} executable names`)),
      card('Total runs', h('div', { class: 'big' }, fmtInt(totalRuns)), h('div', { class: 'sub' }, `Sum of the run counters. ${fmtInt(timeline.length)} run times stored.`)),
      card('Format version', h('div', { class: 'big' }, versions.join(', ') || '–'), h('div', { class: 'sub' }, versionNames(versions))),
      card('Volumes', h('div', { class: 'big' }, link(fmtInt(vols.size), () => this.go({ kind: 'volumes' }))), h('div', { class: 'sub' }, `${fmtInt(once.length)} executables ran only once`)),
      card('File system times', art.mft
        ? h('div', { class: 'big' }, `${fmtInt(art.entries.filter((e) => e.mft.length).length)} of ${fmtInt(art.entries.length)}`)
        : h('div', { class: 'big mid muted' }, 'No $MFT loaded'),
      h('div', { class: 'sub' }, art.mft ? `.pf files found in ${art.mft.file.name} with their MACB times` : 'Open the $MFT with the .pf files to add their MACB times')),
    );

    const runTable = (rows: { e: PfEntry; time: string; note?: string }[]) => h('table', { class: 'mini fixed' },
      h('colgroup', {}, h('col', { class: 'c-time' }), h('col', {}), h('col', { class: 'c-note' })),
      h('thead', {}, h('tr', {}, h('th', {}, 'Run time', tzChip('utc')), h('th', {}, 'Executable'), h('th', {}, ''))),
      h('tbody', {}, rows.map((r) => h('tr', {}, h('td', { class: 'mono' }, r.time), h('td', {}, link(r.e.pf!.exeName, () => openPf(r.e), r.e.exePath || r.e.file.name)), h('td', { class: 'muted' }, r.note ?? '')))));

    const recent = timeline.slice(0, 12).map((x) => ({ e: x.entry, time: x.time, note: x.slot === 0 ? `last run · ${fmtInt(x.entry.pf!.runCount)} runs` : slotName(x.slot).toLowerCase() }));

    const list = (rows: PfEntry[], extra: (e: PfEntry) => string, max = 40) =>
      h('ul', { class: 'flist' }, rows.slice(0, max).map((e) => h('li', {}, link(e.exePath || e.pf!.exeName, () => openPf(e)), h('span', { class: 'muted' }, ` ${extra(e)}`))),
        rows.length > max ? h('li', { class: 'muted' }, `and ${fmtInt(rows.length - max)} more`) : null);
    const runsText = (e: PfEntry) => `${fmtInt(e.pf!.runCount)} run${e.pf!.runCount === 1 ? '' : 's'}`;

    const user = runFromUserFolders(ok);
    const userBox = card('Run from user, temp or download folders',
      h('div', { class: 'sub' }, `${fmtInt(user.length)} .pf files. Path match only on the executable's path (\\Users\\, \\Temp\\, \\Downloads\\, \\AppData\\, \\$Recycle.Bin\\ …).`),
      user.length ? list(user, runsText) : h('p', { class: 'muted' }, 'None found.'));

    const hits = toolHits(ok);
    const byTool = new Map<string, PfEntry[]>();
    for (const x of hits) byTool.set(x.tool, [...(byTool.get(x.tool) ?? []), x.entry]);
    const toolBox = card('Remote access, VPN and admin tools',
      h('div', { class: 'sub' }, 'Name list match on the executable name and path only. A match says the name ran, not what it did.'),
      byTool.size ? h('div', { class: 'findings' }, [...byTool.entries()].map(([tool, es]) => h('details', { class: 'finding' },
        h('summary', {}, h('b', {}, tool), h('span', { class: 'muted' }, ` ${es.length} file${es.length === 1 ? '' : 's'}`)),
        list(es, (e) => `${runsText(e)} · last ${e.lastRun.slice(0, 19)} UTC`)))) : h('p', { class: 'muted' }, 'None found.'));

    const onceBox = card('Ran only once',
      h('div', { class: 'sub' }, `${fmtInt(once.length)} .pf files with a run count of 1, newest first.`),
      once.length ? runTable(once.slice(0, 15).map((e) => ({ e, time: e.lastRun }))) : h('p', { class: 'muted' }, 'None found.'),
      once.length > 15 ? h('div', { class: 'sub' }, `and ${fmtInt(once.length - 15)} more (sort Run count in the Data tab).`) : null);

    const same = sameName(ok);
    const sameBox = card('Same name, more than one .pf',
      h('div', { class: 'sub' }, 'A different hash means a different path or, for hosts like svchost.exe, a different command line.'),
      same.length ? h('ul', { class: 'flist' }, same.slice(0, 20).map((s) => h('li', {},
        link(s.name, () => { this.go({ kind: 'all' }); this.filters = { text: '', cols: [{ col: 'exe', op: 'is', value: s.name }] }; this.render(); }),
        h('span', { class: 'muted' }, ` ${s.entries.length} files`)))) : h('p', { class: 'muted' }, 'None found.'));

    return h('div', { class: 'dash' },
      summary,
      h('div', { class: 'dgrid g2' },
        card('Most recent runs', recent.length ? runTable(recent) : h('p', { class: 'muted' }, 'No run times stored.'),
          h('div', { class: 'sub' }, 'All stored run times (up to 8 per file) from every file, newest first.'),
          link('Open the full run timeline', () => this.go({ kind: 'timeline' }))),
        userBox,
        toolBox,
        onceBox,
        sameBox,
      ));
  }

  // ---------- data tab (Explorer style) ----------

  private dataTab(): HTMLElement {
    const main = h('main', { class: 'body pf-explorer' }, this.side(), this.content());
    return main;
  }

  private side(): HTMLElement {
    const art = this.art!;
    const side = h('aside', { class: 'side', 'aria-label': 'Prefetch files' });
    const v = this.view;
    const viewBtn = (label: string, n: number, to: View, on: boolean) =>
      h('li', {}, h('button', { type: 'button', class: `bm pf-item${on ? ' selected' : ''}`, onclick: () => this.go(to) }, h('span', { class: 'pf-name' }, label), h('span', { class: 'n' }, fmtInt(n))));
    const ok = art.entries.filter((e) => e.pf);
    const errors = art.entries.length - ok.length;
    side.append(
      h('h2', {}, 'Views'),
      h('ul', { class: 'bm-list' },
        viewBtn('All .pf files', art.entries.length, { kind: 'all' }, v.kind === 'all'),
        viewBtn('Run timeline', runTimeline(ok).length, { kind: 'timeline' }, v.kind === 'timeline'),
        viewBtn('Volumes', new Set(ok.flatMap((e) => e.pf!.volumes.map((x) => `${x.devicePath}|${x.serial}`))).size, { kind: 'volumes' }, v.kind === 'volumes'),
        errors ? viewBtn('Files not parsed', errors, { kind: 'errors' }, v.kind === 'errors') : null),
      h('h2', {}, 'Files'));

    const input = h('input', { type: 'search', class: 'filter pf-find', placeholder: 'Find a file. Enter', 'aria-label': 'Find a .pf file', value: this.listFilter });
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); this.listFilter = input.value; this.render(); } });
    input.addEventListener('search', () => { if (!input.value) { this.listFilter = ''; this.render(); } });
    side.append(h('div', { class: 'pf-findwrap' }, input));

    const needle = this.listFilter.trim().toLowerCase();
    const shown = art.entries.filter((e) => !needle || e.file.name.toLowerCase().includes(needle) || (e.exePath && e.exePath.toLowerCase().includes(needle)));
    const ul = h('ul', { class: 'bm-list pf-files' });
    for (const e of shown) {
      const on = v.kind === 'pf' && v.id === e.id;
      ul.append(h('li', {}, h('button', {
        type: 'button', class: `bm pf-item${on ? ' selected' : ''}${e.error ? ' warn' : ''}`, title: e.exePath || e.file.path,
        onclick: () => this.go({ kind: 'pf', id: e.id, sub: v.kind === 'pf' ? v.sub : 'overview' }),
      }, h('span', { class: 'pf-name mono' }, e.file.name.replace(/\.pf$/i, '')), h('span', { class: 'n' }, e.pf ? fmtInt(e.pf.runCount) : '!'))));
    }
    if (!shown.length) ul.append(h('li', { class: 'muted small' }, 'No file names match.'));
    side.append(ul);
    if (v.kind === 'pf') queueMicrotask(() => side.querySelector('.pf-files .selected')?.scrollIntoView({ block: 'nearest' }));
    return side;
  }

  private content(): HTMLElement {
    const c = h('section', { class: 'content' });
    const v = this.view;
    if (v.kind === 'pf') {
      const e = this.art!.entries[v.id];
      if (e) c.append(...this.pfView(e, v.sub));
      return c;
    }
    const t = v.kind === 'all' ? this.allTable() : v.kind === 'timeline' ? this.timelineTable() : v.kind === 'volumes' ? this.volumesTable() : this.errorsTable();
    c.append(...this.tableView(t));
    return c;
  }

  // ----- views over all files -----

  private allTable(): GTable {
    const cols: Column[] = [
      { key: 'file', label: 'Source file', mono: true },
      { key: 'exe', label: 'Executable', mono: true },
      { key: 'hash', label: 'Hash', mono: true },
      { key: 'ver', label: 'Version' },
      { key: 'runs', label: 'Run count' },
      ...RUN_LABELS.map((l, i) => ({ key: `r${i}`, label: l, mono: true })),
      { key: 'path', label: 'Path (from files loaded)', mono: true },
      ...MACB_COLS,
      { key: 'vol', label: 'Volume serial', mono: true },
      { key: 'nfiles', label: 'Files loaded' },
      { key: 'ndirs', label: 'Directories' },
      { key: 'size', label: 'Size' },
      { key: 'mam', label: 'Compressed' },
      { key: 'copyMod', label: 'Loaded copy last modified (UTC)', mono: true },
      { key: 'sha', label: 'SHA-256 of file', mono: true },
    ];
    const rows: GRow[] = this.art!.entries.filter((e) => e.pf).map((e) => {
      const p = e.pf!;
      const cells: Record<string, string> = {
        file: e.file.name, exe: p.exeName, hash: hex8(p.hash), ver: String(p.version), runs: String(p.runCount),
        path: e.exePath, vol: p.volumes.map((x) => hex8(x.serial)).join(', '),
        nfiles: String(p.metrics.length || p.filenames.length), ndirs: String(p.volumes.reduce((s, x) => s + x.dirs.length, 0)),
        size: String(p.sizeField), mam: p.compression ? `${p.compression.signature}, ${p.compression.compressedSize} bytes` : 'no', sha: e.sha256,
        copyMod: copyModified(e), ...macbCells(e),
      };
      p.runTimes.forEach((t, i) => { cells[`r${i}`] = filetimeToString(t); });
      return { key: String(e.id), cells, open: () => this.go({ kind: 'pf', id: e.id, sub: 'overview' }), tone: e.hashMatch === false ? 'warn' as const : undefined };
    });
    const notes = ['Click a row to open that file.', 'Path is the files-loaded entry that ends with the executable name (Windows does not store the path as its own field).'];
    notes.push(this.art!.mft ? 'SI / FN times come from the loaded $MFT ($STANDARD_INFORMATION and $FILE_NAME of each .pf file).' : 'Load the $MFT from the same computer together with the .pf files to add each file\'s SI / FN (MACB) times.');
    notes.push('"Loaded copy last modified" is the time the browser reports for the opened file. Copying can change it; it is not read from the evidence.');
    return { id: 'all', title: 'All .pf files', subtitle: `${fmtInt(rows.length)} files · one row per file`, notes, columns: cols, rows };
  }

  private timelineTable(): GTable {
    const ok = this.art!.entries.filter((e) => e.pf);
    const rows: GRow[] = runTimeline(ok).map((x, i) => ({
      key: String(i),
      cells: { time: x.time, exe: x.entry.pf!.exeName, slot: slotName(x.slot), runs: String(x.entry.pf!.runCount), path: x.entry.exePath, file: x.entry.file.name },
      open: () => this.go({ kind: 'pf', id: x.entry.id, sub: 'overview' }),
    }));
    return {
      id: 'timeline', title: 'Run timeline', subtitle: `${fmtInt(rows.length)} stored run times from ${fmtInt(ok.length)} files, newest first`,
      notes: ['Windows keeps up to 8 run times per file (1 before Windows 8). Older runs are only in the run count.', 'Click a row to open its file.'],
      columns: [
        { key: 'time', label: 'Run time (UTC)', mono: true }, { key: 'exe', label: 'Executable', mono: true }, { key: 'slot', label: 'Slot' },
        { key: 'runs', label: 'Run count' }, { key: 'path', label: 'Path (from files loaded)', mono: true }, { key: 'file', label: 'Source file', mono: true },
      ],
      rows,
    };
  }

  private volumesTable(): GTable {
    const m = new Map<string, { path: string; serial: number; created: bigint; files: Set<number>; dirs: Set<string> }>();
    for (const e of this.art!.entries) {
      for (const v of e.pf?.volumes ?? []) {
        const k = `${v.devicePath}|${v.serial}|${v.created}`;
        const x = m.get(k) ?? { path: v.devicePath, serial: v.serial, created: v.created, files: new Set(), dirs: new Set() };
        x.files.add(e.id);
        v.dirs.forEach((d) => x.dirs.add(d));
        m.set(k, x);
      }
    }
    const rows: GRow[] = [...m.values()].map((x, i) => ({
      key: String(i),
      cells: { path: x.path, serial: hex8(x.serial), created: filetimeToString(x.created), files: String(x.files.size), dirs: String(x.dirs.size) },
      open: () => { this.go({ kind: 'all' }); this.filters = { text: '', cols: [{ col: 'vol', op: 'contains', value: hex8(x.serial) }] }; this.render(); },
    }));
    return {
      id: 'volumes', title: 'Volumes', subtitle: 'Every volume named in the loaded files',
      notes: ['The serial is the volume serial number (the one LNK files and "vol" show). Click a row to list the files that name it.'],
      columns: [
        { key: 'path', label: 'Device path', mono: true }, { key: 'serial', label: 'Serial', mono: true }, { key: 'created', label: 'Volume created (UTC)', mono: true },
        { key: 'files', label: '.pf files' }, { key: 'dirs', label: 'Distinct directories' },
      ],
      rows,
    };
  }

  private errorsTable(): GTable {
    const rows: GRow[] = this.art!.entries.filter((e) => e.error).map((e) => ({ key: String(e.id), cells: { file: e.file.path, size: String(e.file.size), err: e.error!, sha: e.sha256 }, tone: 'warn' }));
    return { id: 'errors', title: 'Files not parsed', subtitle: 'These files looked like Prefetch files but could not be read', columns: [{ key: 'file', label: 'File', mono: true }, { key: 'size', label: 'Size' }, { key: 'err', label: 'Reason' }, { key: 'sha', label: 'SHA-256', mono: true }], rows };
  }

  // ----- one file -----

  private pfView(e: PfEntry, sub: Sub): HTMLElement[] {
    const out: HTMLElement[] = [h('div', { class: 'pathbar' }, h('h1', {}, e.file.name), h('div', { class: 'sub' }, e.exePath || e.file.path))];
    const p = e.pf;
    if (!p) {
      out.push(h('div', { class: 'dash' }, h('div', { class: 'dbox' }, h('h3', {}, 'Not parsed'), h('p', { class: 'warn' }, e.error ?? ''), h('p', { class: 'muted mono small' }, `SHA-256 ${e.sha256}`))));
      return out;
    }
    const subs: [Sub, string, number | null][] = [
      ['overview', 'Overview', null],
      ['loaded', 'Files loaded', p.metrics.length || p.filenames.length],
      ['dirs', 'Directories', p.volumes.reduce((s, v) => s + v.dirs.length, 0)],
      ['refs', 'File references', p.volumes.reduce((s, v) => s + v.fileRefs.length, 0)],
      ['hex', 'Hex', null],
    ];
    out.push(h('div', { class: 'cats' }, subs.map(([id, label, n]) => h('button', {
      type: 'button', class: `cat-chip${sub === id ? ' on' : ''}`, onclick: () => this.go({ kind: 'pf', id: e.id, sub: id }),
    }, label, n === null ? null : h('b', {}, fmtInt(n))))));
    if (sub === 'overview') out.push(this.overview(e, p));
    else if (sub === 'hex') out.push(this.hexView(e));
    else out.push(...this.tableView(sub === 'loaded' ? this.loadedTable(p, e.exePath) : sub === 'dirs' ? this.dirsTable(p) : this.refsTable(p)));
    return out;
  }

  private overview(e: PfEntry, p: PfParsed): HTMLElement {
    const kv = (pairs: [string, (string | Node)[] | string][]) => h('table', { class: 'mini' }, h('tbody', {}, pairs.map(([k, v]) => h('tr', {}, h('td', { class: 'muted' }, k), h('td', { class: 'mono wrap' }, ...(Array.isArray(v) ? v : [v]))))));
    const nameHash = e.hashMatch === undefined ? '' : e.hashMatch ? ' (same as in the file name)' : ' (DIFFERENT from the file name)';
    const header = kv([
      ['Executable name', p.exeName],
      ['Prefetch hash', `${hex8(p.hash)}${nameHash}`],
      ['Run count', fmtInt(p.runCount)],
      ['Format version', `${p.version} · ${p.layout}`],
      ['Signature', p.signature],
      ['Size in header', `${fmtInt(p.sizeField)} bytes`],
      ['Header flags (offset 0x50)', `0x${hex8(p.headerFlags)}`],
      ['Path (from files loaded)', e.exePath],
    ]);
    const runs = h('table', { class: 'mini' },
      h('thead', {}, h('tr', {}, h('th', {}, 'Slot'), h('th', {}, 'Run time', p.runTimes.some((t) => t) ? tzChip('utc') : null))),
      h('tbody', {}, p.runTimes.map((t, i) => h('tr', {}, h('td', {}, slotName(i)), h('td', { class: 'mono' }, filetimeToString(t))))));
    const vols = p.volumes.map((v) => {
      const created = filetimeToString(v.created);
      return h('div', { class: 'dbox' }, h('h3', {}, `Volume ${v.index}`), kv([
        ['Device path', v.devicePath],
        ['Serial', hex8(v.serial)],
        ['Created', created ? [created, tzChip('utc')] : ''],
        ['Directories', fmtInt(v.dirs.length)],
        ['File references', fmtInt(v.fileRefs.length)],
      ]));
    });
    const fileBox = kv([
      ['File', e.file.path],
      ['File size', `${fmtInt(e.file.size)} bytes`],
      ['SHA-256', e.sha256],
      ...(p.compression ? [
        ['Compression', `${p.compression.signature} (Xpress Huffman)`] as [string, string],
        ['Decompressed size', `${fmtInt(p.compression.decompressedSize)} bytes`] as [string, string],
        ...(p.compression.crcStored !== undefined ? [['CRC32 stored / calculated', `${hex8(p.compression.crcStored)} / ${hex8(p.compression.crcCalc ?? 0)}`] as [string, string]] : []),
      ] : [['Compression', 'none'] as [string, string]]),
      ['Sections', `metrics ${fmtInt(p.metricsCount)} at 0x${p.metricsOffset.toString(16)}, trace chains ${fmtInt(p.traceCount)} at 0x${p.traceOffset.toString(16)}, strings ${fmtInt(p.stringsSize)} bytes at 0x${p.stringsOffset.toString(16)}, volumes ${p.volumesCount} at 0x${p.volumesOffset.toString(16)}`],
    ]);
    const fsBox = this.fsTimesBox(e);
    const warn = p.warnings.length ? h('div', { class: 'dbox' }, h('h3', {}, 'Reader notes'), h('ul', { class: 'notes' }, p.warnings.map((w) => h('li', { class: 'warn' }, w)))) : null;
    return h('div', { class: 'dash' },
      tzBanner(new Set(p.runTimes.some((t) => t) || p.volumes.some((v) => v.created) || e.mft.length ? ['utc'] : [])) ?? h('span'),
      h('div', { class: 'dgrid g2' },
        h('div', { class: 'dbox' }, h('h3', {}, 'Header'), header),
        h('div', { class: 'dbox' }, h('h3', {}, `Run times (${p.runTimes.filter((t) => t).length} of ${p.runTimes.length} slots used)`), runs,
          h('div', { class: 'sub' }, p.runCount > p.runTimes.length ? `Run count is ${fmtInt(p.runCount)}; only the last ${p.runTimes.length} run times are kept.` : '')),
        ...vols,
        fsBox,
        h('div', { class: 'dbox' }, h('h3', {}, 'File'), fileBox),
        warn));
  }

  /** File system (MACB) times of the .pf file from the loaded $MFT. */
  private fsTimesBox(e: PfEntry): HTMLElement {
    const mft = this.art!.mft;
    const box = h('div', { class: 'dbox' }, h('h3', {}, 'File system times (MACB)'));
    const copy = copyModified(e);
    const copyLine = h('div', { class: 'sub' }, 'Loaded copy last modified, as the browser reports it: ', h('span', { class: 'mono' }, copy || '–'), copy ? tzChip('utc') : null, '. Copying can change this time; it is not from the evidence.');
    if (!mft) {
      box.append(h('p', { class: 'muted' }, 'A .pf file does not store its own created / modified / accessed times. NTFS keeps them in the $MFT. Open the $MFT from the same computer together with the .pf files to show them here.'), copyLine);
      return box;
    }
    if (!e.mft.length) {
      box.append(h('p', { class: 'muted' }, `${e.file.name} was not found in a Prefetch folder in the loaded $MFT (${mft.file.name}). The $MFT may have been exported before this file was created, or from another computer.`), copyLine);
      return box;
    }
    for (const r of e.mft) {
      const t = (x?: bigint) => filetimeToString(x ?? 0n);
      const row = (label: string, k: keyof Macb) => h('tr', {}, h('td', { class: 'muted' }, label), h('td', { class: 'mono' }, t(r.si?.[k])), h('td', { class: 'mono' }, t(r.fn?.[k])));
      box.append(
        h('div', { class: 'sub' }, `$MFT record ${fmtInt(r.record)}, sequence ${r.seq}, ${r.inUse ? 'in use' : 'DELETED (record not in use)'} · ${r.parentPath}\\${r.name}${r.size !== undefined ? ` · ${fmtInt(r.size)} bytes` : ''}`),
        h('table', { class: 'mini' },
          h('thead', {}, h('tr', {}, h('th', {}, ''), h('th', {}, '$STANDARD_INFORMATION', tzChip('utc')), h('th', {}, '$FILE_NAME', tzChip('utc')))),
          h('tbody', {}, row('Modified (M)', 'modified'), row('Accessed (A)', 'accessed'), row('MFT record changed (C)', 'recordChanged'), row('Created (B, born)', 'created'))));
    }
    const newest = filetimeToString(mft.newestModified);
    if (newest && e.lastRun > newest) box.append(h('div', { class: 'sub warn' }, `This file's last run (${e.lastRun.slice(0, 19)}) is newer than anything in the loaded $MFT (newest modified time ${newest.slice(0, 19)}). The $MFT was exported earlier than the .pf file, so its times for this file are older.`));
    box.append(copyLine);
    return box;
  }

  private loadedTable(p: PfParsed, exe: string): GTable {
    const v17 = p.version === 17;
    // Like PECmd: mark the executable itself, and highlight names with TEMP or TMP in them.
    const tone = (name: string): 'warn' | undefined => (/TEMP|TMP/i.test(name) ? 'warn' : undefined);
    const isExe = (name: string) => (exe && name === exe ? 'yes' : '');
    const rows: GRow[] = p.metrics.length
      ? p.metrics.map((m) => ({
        key: String(m.index),
        tone: tone(m.fileName),
        cells: {
          n: String(m.index + 1), name: m.fileName, exe: isExe(m.fileName), a: String(m.a), b: String(m.b), avg: m.avg === undefined ? '' : String(m.avg), flags: `0x${hex8(m.flags)}`,
          entry: m.mftEntry ? String(m.mftEntry) : '', seq: m.mftEntry ? String(m.mftSeq) : '',
        },
      }))
      : p.filenames.map((f, i) => ({ key: String(i), tone: tone(f), cells: { n: String(i + 1), name: f, exe: isExe(f) } }));
    return {
      id: 'loaded', title: 'Files loaded', subtitle: `${fmtInt(rows.length)} files referenced in the first seconds of the run, in stored order`,
      notes: ['MFT entry and sequence are the NTFS file reference stored for the file (blank when Windows stored none).', 'Names containing TEMP or TMP are highlighted (a text match only, as PECmd does).'],
      columns: [
        { key: 'n', label: '#' }, { key: 'name', label: 'File name', mono: true }, { key: 'exe', label: 'Executable' },
        { key: 'entry', label: 'MFT entry' }, { key: 'seq', label: 'Sequence' },
        { key: 'a', label: v17 ? 'Start time' : 'Trace chain index' }, { key: 'b', label: v17 ? 'Duration' : 'Trace chain count' },
        { key: 'avg', label: 'Average duration' }, { key: 'flags', label: 'Flags', mono: true },
      ],
      rows,
    };
  }

  private dirsTable(p: PfParsed): GTable {
    const rows: GRow[] = [];
    for (const v of p.volumes) v.dirs.forEach((d, i) => rows.push({ key: `${v.index}:${i}`, cells: { n: String(i + 1), dir: d, vol: String(v.index), serial: hex8(v.serial) } }));
    return { id: 'dirs', title: 'Directories', subtitle: 'Directories referenced, per volume, in stored order', columns: [{ key: 'n', label: '#' }, { key: 'dir', label: 'Directory', mono: true }, { key: 'vol', label: 'Volume' }, { key: 'serial', label: 'Volume serial', mono: true }], rows };
  }

  private refsTable(p: PfParsed): GTable {
    const rows: GRow[] = [];
    for (const v of p.volumes) v.fileRefs.forEach((r, i) => rows.push({ key: `${v.index}:${i}`, cells: { n: String(i + 1), entry: String(r.entry), seq: String(r.seq), vol: String(v.index), serial: hex8(v.serial) } }));
    return {
      id: 'refs', title: 'File references', subtitle: 'NTFS file references stored per volume (MFT entry and sequence)',
      notes: ['Entry 0 with sequence 0 is an empty slot as stored.'],
      columns: [{ key: 'n', label: '#' }, { key: 'entry', label: 'MFT entry' }, { key: 'seq', label: 'Sequence' }, { key: 'vol', label: 'Volume' }, { key: 'serial', label: 'Volume serial', mono: true }],
      rows,
    };
  }

  private hexView(e: PfEntry): HTMLElement {
    const box = h('div', { class: 'pf-hex' }, h('p', { class: 'muted' }, 'Reading…'));
    void this.art!.reparse(e).then((p) => {
      clear(box);
      box.append(
        h('p', { class: 'muted small' }, p.compression ? `Decompressed SCCA data (${fmtInt(p.body.length)} bytes, a copy in memory; the file itself is compressed). First 64 KB shown.` : `File data (${fmtInt(p.body.length)} bytes). First 64 KB shown.`),
        h('pre', { class: 'hex', 'aria-label': 'Hex view' }, hexDump(p.body)));
    }).catch((err) => { clear(box); box.append(h('p', { class: 'warn' }, String(err))); });
    return box;
  }

  // ----- shared table view -----

  private tableView(t: GTable): HTMLElement[] {
    const out: HTMLElement[] = [];
    if (this.view.kind !== 'pf') out.push(h('div', { class: 'pathbar' }, h('h1', {}, t.title), t.subtitle ? h('div', { class: 'sub' }, t.subtitle) : null));
    else out.push(h('div', { class: 'pathbar slim' }, h('div', { class: 'sub' }, t.subtitle ?? '')));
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
      // Columns with no value anywhere are left out.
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
          tr.append(h('td', { class: col.mono ? 'mono' : '', title: v.length > 60 ? v : undefined }, v));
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
      h('h1', {}, 'Open Prefetch files'),
      h('p', {}, 'Load .pf files from C:\\Windows\\Prefetch, or select the whole folder. Add the $MFT from the same computer to see each .pf file\'s MACB times. Other files are left out.'),
      h('div', { class: 'dropzone' },
        h('div', { class: 'choices' },
          h('button', { type: 'button', class: 'btn primary big', onclick: () => this.fileInput.click() }, icon('file', 18), 'Select .pf files'),
          h('button', { type: 'button', class: 'btn big', onclick: () => this.folderInput.click() }, icon('folder', 18), 'Select a folder')),
        h('span', { class: 'muted' }, 'or drop .pf files anywhere on this page'),
        h('div', { class: 'chips' }, c.accepts.map((x) => h('span', { class: 'chip' }, x)))),
      h('ul', { class: 'promises' },
        h('li', {}, 'Runs fully offline. The page blocks all network requests.'),
        h('li', {}, 'Evidence files are only read, never modified. Compressed files are decompressed in memory.'),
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
    const sel = this.tab === 'data' && v.kind === 'pf' ? art.entries[v.id] : undefined;
    if (sel) this.statusBar.append(h('span', { class: 'mono' }, `${sel.file.name} · SHA-256 ${sel.sha256.slice(0, 16)}…`));
    else this.statusBar.append(h('span', {}, `${fmtInt(art.entries.length)} files · SHA-256 per file`));
    if (art.mft) this.statusBar.append(h('span', { class: 'mono', title: `${art.mft.file.path}: ${art.mft.sha256}` }, `${art.mft.file.name} · SHA-256 ${art.mft.sha256.slice(0, 16)}…`));
    if (failed.length) this.statusBar.append(h('span', { class: 'warn', title: failed.map((s) => s.file.path).join('\n') }, `CHECK FAILED: ${failed.length} file${failed.length === 1 ? '' : 's'} changed while being read`));
  }
}

const MACB_COLS: Column[] = [
  { key: 'siM', label: 'SI Modified (UTC)', mono: true }, { key: 'siA', label: 'SI Accessed (UTC)', mono: true },
  { key: 'siC', label: 'SI Record changed (UTC)', mono: true }, { key: 'siB', label: 'SI Created (UTC)', mono: true },
  { key: 'fnM', label: 'FN Modified (UTC)', mono: true }, { key: 'fnA', label: 'FN Accessed (UTC)', mono: true },
  { key: 'fnC', label: 'FN Record changed (UTC)', mono: true }, { key: 'fnB', label: 'FN Created (UTC)', mono: true },
  { key: 'mftRec', label: '$MFT record' },
];

function macbCells(e: PfEntry): Record<string, string> {
  const r = e.mft[0];
  if (!r) return {};
  const t = (x?: bigint) => filetimeToString(x ?? 0n);
  return {
    siM: t(r.si?.modified), siA: t(r.si?.accessed), siC: t(r.si?.recordChanged), siB: t(r.si?.created),
    fnM: t(r.fn?.modified), fnA: t(r.fn?.accessed), fnC: t(r.fn?.recordChanged), fnB: t(r.fn?.created),
    mftRec: `${r.record}-${r.seq}${r.inUse ? '' : ' (deleted)'}`,
  };
}

/** The opened copy's last modified time from the browser (milliseconds), as UTC text. */
function copyModified(e: PfEntry): string {
  const ms = e.file.lastModified;
  if (!ms) return '';
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return '';
  const iso = d.toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 23)}`;
}

function versionNames(vs: number[]): string {
  const n: Record<number, string> = { 17: 'Windows XP / 2003', 23: 'Windows Vista / 7', 26: 'Windows 8 / 8.1', 30: 'Windows 10 / 11', 31: 'Windows 11 (seen on 24H2)' };
  return vs.map((v) => n[v] ?? `version ${v}`).join(', ');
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
