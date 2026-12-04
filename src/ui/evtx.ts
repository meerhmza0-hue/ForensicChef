import type { ArtifactPlugin, EvidenceFile } from '../core/plugin';
import { fromFile, loadEvidence } from '../core/loader';
import { clear, h, icon, pathIcon, reveal, showProgress } from './dom';
import { networkBlocked, brandLink } from './chrome';
import { themeToggle } from './theme';
import { hexDump } from './hexdump';
import { EV_SOURCE, isEvtxName, type Ev, type EvtxArtifact, type LogFile } from '../plugins/evtx';
import { looksLikeEvtx } from '../plugins/evtx/evtx';
import { toXml } from '../plugins/evtx/binxml';
import { bucket, parseQuery, QueryError, run, type QResult, type QRow } from '../plugins/evtx/query';

/**
 * Event log tool page (john's pick, 2026-12-04: layout A). Tabs:
 * Dashboard, Data (search bar with the pipe query language, a bar chart of
 * events over time, fields in the results, events or statistics), and
 * Recovered Logs (the same search over records found in unused space).
 *
 * john, 2026-12-04: times are shown as parsed with no time zone tags; only
 * the fields inside the file are shown (no message text). Searches run on
 * Enter only. No export.
 */

const PAGE = 200;
type Tab = 'dashboard' | 'data' | 'recovered';
type Sub = 'fields' | 'xml' | 'hex';

const fmtInt = (n: number) => n.toLocaleString('en-US');
const plural = (n: number, w: string) => `${fmtInt(n)} ${w}${n === 1 ? '' : 's'}`;
const quote = (v: string) => {
  if (/^[^\s|(),"'=<>!]+$/.test(v) && !/^(and|or|not|in)$/i.test(v)) return v;
  if (!v.includes('"') && !v.endsWith('\\')) return `"${v}"`;
  if (!v.includes("'")) return `'${v}'`;
  return `"${v.replace(/"/g, '\\"')}"`;
};

/** Quick checks (john OK'd the list, 2026-12-04). Each only fills in a query. */
const QUICK: { label: string; q: string }[] = [
  { label: 'Logons and failed logons', q: 'channel=Security EventID IN (4624,4625,4648) | table TimeCreated, EventID, TargetUserName, TargetDomainName, LogonType, IpAddress, WorkstationName, ProcessName' },
  { label: 'Failed logons by user', q: 'channel=Security EventID=4625 | stats count, min(TimeCreated), max(TimeCreated) by TargetUserName, IpAddress | sort -count' },
  { label: 'Special privileges (4672)', q: 'channel=Security EventID=4672 | table TimeCreated, SubjectUserName, SubjectDomainName, SubjectLogonId, PrivilegeList' },
  { label: 'RDP logons (type 10)', q: 'channel=Security EventID=4624 LogonType=10 | table TimeCreated, TargetUserName, IpAddress, WorkstationName' },
  { label: 'Log cleared', q: '(channel=Security EventID=1102) OR (channel=System EventID=104)' },
  { label: 'New services', q: '(channel=System EventID=7045) OR (channel=Security EventID=4697)' },
  { label: 'Scheduled tasks', q: '(channel=Security EventID IN (4698,4699,4700,4701,4702)) OR (channel=*TaskScheduler* EventID IN (106,140,141,200,201))' },
  { label: 'User and group changes', q: 'channel=Security EventID IN (4720,4722,4723,4724,4725,4726,4728,4732,4738,4756)' },
];

const DEFAULT_COLS = ['TimeCreated', 'EventID', 'Provider', 'Channel', 'Computer', 'EventRecordID'];
const RECOVERED_COLS = ['TimeCreated', 'RecordWritten', 'RecordNumber', 'EventID', 'Provider', 'Channel', 'File', 'RecoveredFrom', 'SameAsLiveRecord', 'Summary'];

/** One searchable dataset (live events or recovered records) with its own state. */
class SearchView {
  query = '';
  result?: QResult<Ev>;
  error?: { msg: string; pos: number };
  page = 0;
  open = new Map<number, Sub>();
  fieldOpen?: string;
  colFilters = new Map<string, string>();
  sort: { col: string; dir: 1 | -1 } | null = null;
  ms = 0;
  /** Columns the user picked with the Columns button (event view); kept across searches. */
  userCols?: string[];
  /** Columns hidden from a statistics table (by name, lower case). */
  hiddenStat = new Set<string>();
  colsOpen = false;
  colFind = '';
  constructor(readonly kind: 'live' | 'recovered', readonly items: Ev[], readonly redraw: () => void) {
    this.runQuery('');
  }

  runQuery(q: string) {
    this.query = q;
    this.page = 0;
    this.open.clear();
    this.colFilters.clear();
    this.sort = null;
    this.hiddenStat.clear();
    const t0 = performance.now();
    try {
      const pq = parseQuery(q.trim() || '*');
      this.result = run(pq, this.items, EV_SOURCE);
      this.error = undefined;
    } catch (e) {
      this.error = e instanceof QueryError ? { msg: e.message, pos: e.pos } : { msg: e instanceof Error ? e.message : String(e), pos: 0 };
    }
    this.ms = performance.now() - t0;
  }
}

export class EvtxApp {
  private life = new AbortController();
  private art?: EvtxArtifact;
  private skipped: EvidenceFile[] = [];
  private tab: Tab = 'dashboard';
  private live?: SearchView;
  private rec?: SearchView;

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
    this.tabBar = h('nav', { class: 'srum-tabs', role: 'tablist', 'aria-label': 'Event log views' });
    this.body = h('div', { class: 'srum-content ev-body', 'aria-live': 'polite' });
    this.statusBar = h('footer', { class: 'status' });
    this.busy = h('div', { class: 'busy hidden', role: 'status' });
    this.overlay = h('div', { class: 'drop hidden' }, h('div', {}, 'Drop event logs'), h('small', {}, 'Files are read in this browser only'));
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
    showProgress(this.busy, `Checking ${plural(files.length, 'file')}…`);
    await new Promise((r) => setTimeout(r, 30));
    try {
      const got: EvidenceFile[] = [];
      const skipped: EvidenceFile[] = [];
      for (const f of files) {
        if (isEvtxName(f) || (f.size >= 8 && looksLikeEvtx(await f.peek(8)))) got.push(f);
        else skipped.push(f);
      }
      if (!got.length) {
        this.toast('No event log (.evtx) found in what was opened.');
        return;
      }
      const res = await loadEvidence([this.plugin], got, (m, f) => showProgress(this.busy, m, f));
      if (this.life.signal.aborted) return;
      if (res.errors.length) this.toast(`Could not open: ${res.errors.map((e) => e.message).join('; ')}`);
      const art = res.opened[0] as EvtxArtifact | undefined;
      if (art) {
        this.art = art;
        this.skipped = skipped;
        this.tab = 'dashboard';
        const redraw = () => this.render();
        this.live = new SearchView('live', art.events, redraw);
        this.rec = new SearchView('recovered', art.recovered, redraw);
      }
    } catch (e) {
      this.toast(e instanceof Error ? e.message : String(e));
    } finally {
      showProgress(this.busy, '');
      this.render();
    }
  }

  // ---------- render ----------

  private render() {
    clear(this.tabBar);
    this.tabBar.classList.toggle('hidden', !this.art);
    const tabs: [Tab, string][] = [['dashboard', 'Dashboard'], ['data', 'Data'], ['recovered', `Recovered Logs${this.art ? ` (${fmtInt(this.art.recovered.length)})` : ''}`]];
    for (const [id, label] of tabs) {
      this.tabBar.append(h('button', {
        type: 'button', role: 'tab', class: `stab${this.tab === id ? ' on' : ''}`, 'aria-selected': String(this.tab === id),
        onclick: () => { this.tab = id; this.render(); },
      }, label));
    }
    clear(this.body);
    if (!this.art) this.body.append(this.welcome());
    else if (this.tab === 'dashboard') this.body.append(this.dashboard());
    else this.body.append(this.searchPage(this.tab === 'data' ? this.live! : this.rec!));
    this.renderStatus();
  }

  private ask(q: string, tab: 'data' | 'recovered' = 'data') {
    this.tab = tab;
    (tab === 'data' ? this.live! : this.rec!).runQuery(q);
    this.render();
  }

  // ---------- dashboard ----------

  private dashboard(): HTMLElement {
    const art = this.art!;
    const card = (title: string, ...body: (Node | string | null)[]) => h('div', { class: 'dbox' }, h('h3', {}, title), ...body);
    const link = (label: string, fn: () => void, title?: string) => h('button', { type: 'button', class: 'linkish', title: title ?? '', onclick: fn }, label);
    const ev = art.events;
    const parsedLogs = art.logs.filter((l) => l.parsed);
    const emptyLogs = parsedLogs.filter((l) => !l.parsed!.records.length);
    const times = ev.map((e) => e.map.get('timecreated') ?? '').filter(Boolean).sort();
    const computers = countBy(ev, (e) => e.map.get('computer'));

    const summary = h('div', { class: 'dgrid g4' },
      card('Logs loaded', h('div', { class: 'big' }, fmtInt(art.logs.length)),
        h('div', { class: 'sub' }, `${fmtInt(emptyLogs.length)} with no events${art.logs.some((l) => l.error) ? ` · ${fmtInt(art.logs.filter((l) => l.error).length)} not parsed` : ''}`)),
      card('Events', h('div', { class: 'big' }, link(fmtInt(ev.length), () => this.ask('*'))),
        h('div', { class: 'sub' }, `${plural(countBy(ev, (e) => e.map.get('channel')).size, 'channel')} · ${plural(computers.size, 'computer')}`)),
      card('Recovered records', h('div', { class: 'big' }, art.recovered.length ? link(fmtInt(art.recovered.length), () => this.ask('*', 'recovered')) : '0'),
        h('div', { class: 'sub' }, 'Found in unused space, outside the live records')),
      card('TimeCreated range', h('div', { class: 'big mid mono' }, times.length ? times[0] : '–'), h('div', { class: 'big mid mono' }, times.length ? times[times.length - 1] : ''),
        h('div', { class: 'sub' }, 'Earliest and latest, as stored')));

    // Logs table.
    const logsBox = card('Logs',
      h('div', { class: 'table-wrap' }, h('table', { class: 'mini ev-logs' },
        h('thead', {}, h('tr', {}, ['File', 'Channel', 'Events', 'Recovered', 'First TimeCreated', 'Last TimeCreated', 'Chunks (header)', 'Flags', 'Checks'].map((x) => h('th', {}, x)))),
        h('tbody', {}, art.logs.map((l) => this.logRow(l, link))))));

    const chanBox = card('Events per channel', bars([...countBy(ev, (e) => e.map.get('channel')).entries()], (k) => this.ask(`channel=${quote(k)}`)));
    const idBox = card('Top event IDs', bars([...countBy(ev, (e) => {
      const id = e.map.get('eventid');
      return id ? `${id} · ${e.map.get('channel') ?? ''}` : undefined;
    }).entries()].slice(0, 15), (k) => {
      const [id, c] = k.split(' · ');
      this.ask(`channel=${quote(c)} EventID=${id}`);
    }));
    const levelBox = card('Events by Level', h('div', { class: 'sub' }, 'Level number as stored in the System block.'),
      bars([...countBy(ev, (e) => e.map.get('level')).entries()], (k) => this.ask(`Level=${quote(k)}`)));
    const compBox = card('Computers', bars([...computers.entries()], (k) => this.ask(`Computer=${quote(k)}`)));

    // Needs a look.
    const look: HTMLElement[] = [];
    const lookItem = (label: string, n: number, fn?: () => void) => look.push(h('li', {}, n && fn ? link(label, fn) : h('span', {}, label), h('span', { class: 'muted' }, ` ${fmtInt(n)}`)));
    const dirty = parsedLogs.filter((l) => l.parsed!.header.flags & 1);
    const behind = parsedLogs.filter((l) => l.parsed!.chunks.some((c) => c.valid && c.beyondHeader && c.records));
    const crcBad = parsedLogs.filter((l) => l.parsed!.header.crcCalc !== l.parsed!.header.crcStored || l.parsed!.chunks.some((c) => c.valid && (!c.headerCrcOk || !c.dataCrcOk)));
    const decodeErr = ev.filter((e) => e.rec.error).length;
    lookItem('Logs with no events', emptyLogs.length);
    lookItem('Logs marked dirty (not closed cleanly)', dirty.length);
    lookItem('Logs with events in chunks past the header\'s chunk count', behind.length);
    lookItem('Logs with a checksum mismatch', crcBad.length);
    lookItem('Events whose XML could not be decoded', decodeErr, () => this.ask('DecodeError=*'));
    lookItem('Recovered records', art.recovered.length, () => this.ask('*', 'recovered'));
    const lookBox = card('Needs a look', h('div', { class: 'sub' }, 'Counts only. Logs are listed in the Logs table above.'), h('ul', { class: 'flist' }, look));

    const out = h('div', { class: 'dash' }, summary, logsBox, h('div', { class: 'dgrid g2' }, chanBox, idBox, levelBox, compBox, lookBox));
    if (this.skipped.length) {
      out.append(card('Not event logs (not parsed)', h('div', { class: 'sub' }, 'Files in what was opened that are not .evtx files.'),
        h('ul', { class: 'flist' }, this.skipped.map((f) => h('li', { class: 'mono' }, f.path, h('span', { class: 'muted' }, ` ${fmtInt(f.size)} bytes`))))));
    }
    return out;
  }

  private logRow(l: LogFile, link: (label: string, fn: () => void, title?: string) => HTMLElement): HTMLElement {
    const p = l.parsed;
    const fq = `File=${quote(l.file.name)}`;
    if (!p) return h('tr', { class: 'warn' }, h('td', { class: 'mono' }, l.file.name), h('td', { colspan: '8' }, `Not parsed: ${l.error ?? ''}`));
    const times = p.records.map((r) => r.fields.find(([k]) => k === 'TimeCreated')?.[1] ?? '').filter(Boolean).sort();
    const valid = p.chunks.filter((c) => c.valid).length;
    const flags: string[] = [];
    if (p.header.flags & 1) flags.push('dirty');
    if (p.header.flags & 2) flags.push('full');
    if (p.header.flags & ~3) flags.push(`0x${p.header.flags.toString(16)}`);
    const checks: string[] = [];
    if (p.header.crcCalc !== p.header.crcStored) checks.push('file header checksum mismatch');
    const badH = p.chunks.filter((c) => c.valid && !c.headerCrcOk).length;
    const badD = p.chunks.filter((c) => c.valid && !c.dataCrcOk).length;
    if (badH) checks.push(`${plural(badH, 'chunk header')} checksum mismatch`);
    if (badD) checks.push(`${badD} chunk record checksum mismatch`);
    checks.push(...p.warnings.filter((w) => !/checksum/.test(w)));
    return h('tr', { class: checks.length ? 'warn' : '' },
      h('td', { class: 'mono' }, link(l.file.name, () => this.ask(fq), l.file.path)),
      h('td', {}, l.channel),
      h('td', { class: 'num' }, p.records.length ? link(fmtInt(p.records.length), () => this.ask(fq)) : '0'),
      h('td', { class: 'num' }, p.recovered.length ? link(fmtInt(p.recovered.length), () => this.ask(fq, 'recovered')) : '0'),
      h('td', { class: 'mono' }, times[0] ?? ''),
      h('td', { class: 'mono' }, times[times.length - 1] ?? ''),
      h('td', { class: 'num' }, `${valid} (${p.header.chunkCount})`),
      h('td', {}, flags.join(', ')),
      h('td', {}, checks.length ? checks.join('; ') : 'OK'));
  }

  // ---------- search page (Data and Recovered Logs) ----------

  private searchPage(v: SearchView): HTMLElement {
    const page = h('div', { class: 'ev-page' });
    if (v.kind === 'recovered') {
      page.append(h('div', { class: 'ev-banner' }, icon('info', 14),
        h('span', {}, 'Records found in space no live record uses (the unused end of a chunk, chunks with no valid header). Each was checked for the record signature, a size that fits and the size copy at its end. They are not part of the log as Windows reads it; a record with the same bytes as a live one is marked.')));
    }
    // Query bar.
    const input = h('input', {
      type: 'text', class: 'ev-q mono', spellcheck: 'false', autocomplete: 'off', 'aria-label': 'Query',
      placeholder: 'e.g. channel=Security EventID=4624 | stats count by TargetUserName   (Enter to search)', value: v.query,
    });
    const go = () => { v.runQuery(input.value); this.render(); };
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); go(); } });
    page.append(h('div', { class: 'ev-qbar' },
      h('label', { class: 'ev-qwrap' }, h('span', { class: 'ev-prompt mono', 'aria-hidden': 'true' }, '>'), input),
      h('button', { type: 'button', class: 'btn primary', onclick: go }, icon('search', 14), 'Search'),
      v.query ? h('button', { type: 'button', class: 'btn ghost', onclick: () => { v.runQuery(''); this.render(); } }, 'Clear') : null,
      h('details', { class: 'ev-help' }, h('summary', {}, 'Query help'), queryHelp())));
    if (v.error) {
      page.append(h('div', { class: 'ev-err', role: 'alert' }, h('div', { class: 'mono' }, v.query), h('div', { class: 'mono' }, ' '.repeat(Math.max(0, v.error.pos)) + '^'), h('div', {}, v.error.msg)));
    }
    if (v.kind === 'live') {
      page.append(h('div', { class: 'ev-quick' }, h('span', { class: 'muted' }, 'Quick checks:'),
        QUICK.map((qc) => h('button', { type: 'button', class: 'chip linkchip', title: qc.q, onclick: () => this.ask(qc.q) }, qc.label))));
    }
    const res = v.result;
    if (!res || v.error) return page;

    page.append(this.histogram(v, res));
    const main = h('div', { class: 'ev-main' });
    main.append(this.fieldsPanel(v, res));
    const right = h('section', { class: 'ev-results' });
    right.append(this.resultsTable(v, res));
    main.append(right);
    page.append(main);
    return page;
  }

  /** Bar chart of the events matched by the search part, by TimeCreated. */
  private histogram(v: SearchView, res: QResult<Ev>): HTMLElement {
    const items = res.transformed ? null : res.rows.filter((r) => r.item).map((r) => r.item!);
    const box = h('div', { class: 'ev-hist' });
    const times = (items ?? []).map((e) => e.map.get('timecreated')).filter((t): t is string => !!t).sort();
    const head = h('div', { class: 'ev-hist-head' },
      h('span', {}, res.transformed ? `${fmtInt(res.matched)} events matched · ${plural(res.rows.length, 'result row')}` : `${fmtInt(res.rows.length)} events`),
      h('span', { class: 'muted' }, `${v.ms < 1 ? '<1' : Math.round(v.ms)} ms`));
    box.append(head);
    if (!times.length) return box;
    const span = pickSpan(times[0], times[times.length - 1]);
    const counts = new Map<string, number>();
    for (const t of times) {
      const b = bucket(t, span.minutes);
      if (b) counts.set(b, (counts.get(b) ?? 0) + 1);
    }
    const keys = [...counts.keys()].sort();
    const max = Math.max(...counts.values());
    const chart = h('div', { class: 'ev-bars', role: 'list', 'aria-label': `Events per ${span.label} by TimeCreated` });
    for (const k of keys) {
      const n = counts.get(k)!;
      const end = addMinutes(k, span.minutes);
      const bar = h('button', {
        type: 'button', class: 'ev-bar', role: 'listitem', title: `${k} to ${end}: ${plural(n, 'event')}. Click to narrow to this ${span.label}.`,
        onclick: () => {
          const q = v.query.trim();
          const cut = q.indexOf('|');
          const search = (cut >= 0 ? q.slice(0, cut) : q).trim();
          const rest = cut >= 0 ? ' ' + q.slice(cut) : '';
          v.runQuery(`${search && search !== '*' ? `(${search}) ` : ''}TimeCreated>="${k}" TimeCreated<"${end}"${rest}`);
          this.render();
        },
      });
      bar.style.height = `${Math.max(3, Math.round((n / max) * 100))}%`;
      chart.append(bar);
    }
    box.append(chart, h('div', { class: 'ev-axis mono' }, h('span', {}, keys[0]), h('span', { class: 'muted' }, `one bar per ${span.label}, TimeCreated as stored`), h('span', {}, keys[keys.length - 1])));
    return box;
  }

  /** Field names in the results with their distinct counts; click for top values. */
  private fieldsPanel(v: SearchView, res: QResult<Ev>): HTMLElement {
    const side = h('aside', { class: 'ev-fields', 'aria-label': 'Fields in results' });
    side.append(h('h2', {}, 'Fields in results'));
    const sample = res.rows.slice(0, 20000);
    const stats = new Map<string, { name: string; rows: number; vals: Map<string, number> }>();
    for (const r of sample) {
      const pairs: [string, string][] = r.item ? r.item.fields : [];
      const names = new Map((res.columns ?? []).map((c) => [c.toLowerCase(), c]));
      const extra: [string, string][] = r.vals ? [...r.vals.entries()].map(([k, val]) => [names.get(k) ?? k, val]) : [];
      for (const [k, val] of [...pairs, ...extra]) {
        const lc = k.toLowerCase();
        let s = stats.get(lc);
        if (!s) stats.set(lc, (s = { name: k, rows: 0, vals: new Map() }));
        s.rows++;
        if (s.vals.size < 5000) s.vals.set(val, (s.vals.get(val) ?? 0) + 1);
      }
    }
    const list = [...stats.values()].sort((a, b) => b.rows - a.rows || a.name.localeCompare(b.name));
    if (!list.length) { side.append(h('p', { class: 'muted small' }, 'No fields.')); return side; }
    const ul = h('ul', { class: 'ev-flist' });
    for (const s of list) {
      const open = v.fieldOpen === s.name.toLowerCase();
      const li = h('li', {}, h('button', {
        type: 'button', class: `ev-fname${open ? ' on' : ''}`, 'aria-expanded': String(open),
        onclick: () => { v.fieldOpen = open ? undefined : s.name.toLowerCase(); this.render(); },
      }, h('span', { class: 'mono' }, s.name), h('span', { class: 'muted' }, fmtInt(s.vals.size))));
      if (open) {
        const top = [...s.vals.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10);
        li.append(h('div', { class: 'ev-top' },
          h('div', { class: 'muted small' }, `${fmtInt(s.rows)} of ${fmtInt(sample.length)} rows have it · top values:`),
          h('ul', {}, top.map(([val, n]) => h('li', {},
            h('button', { type: 'button', class: 'linkish mono', title: `Add ${s.name}=${val} to the search`, onclick: () => { v.runQuery(addFilter(v.query, `${s.name}=${quote(val)}`)); this.render(); } }, val === '' ? '(empty)' : val.length > 60 ? val.slice(0, 60) + '…' : val),
            h('span', { class: 'muted' }, ` ${fmtInt(n)}`)))),
          h('div', { class: 'ev-top-actions' },
            res.transformed ? null : h('button', { type: 'button', class: 'btn small', onclick: () => { v.runQuery(`${v.query.trim() || '*'} | top 20 ${s.name}`); this.render(); } }, 'Top values'),
            res.transformed ? null : h('button', { type: 'button', class: 'btn small', onclick: () => { v.runQuery(`${v.query.trim() || '*'} | stats count, min(TimeCreated), max(TimeCreated) by ${s.name} | sort -count`); this.render(); } }, 'Count by'))));
      }
      ul.append(li);
    }
    side.append(ul);
    return side;
  }

  private defaultCols(v: SearchView): string[] {
    return v.kind === 'recovered' ? RECOVERED_COLS : [...DEFAULT_COLS, 'Summary'];
  }

  private columnsFor(v: SearchView, res: QResult<Ev>): string[] {
    if (res.columns) {
      const shown = res.columns.filter((c) => !v.hiddenStat.has(c.toLowerCase()));
      return shown.length ? shown : res.columns;
    }
    return v.userCols?.length ? v.userCols : this.defaultCols(v);
  }

  /** Every column the user can pick: fields seen in the results (first 20,000 rows), plus Summary. */
  private availableCols(v: SearchView, res: QResult<Ev>): string[] {
    if (res.columns) return res.columns;
    const seen = new Map<string, string>();
    for (const c of this.defaultCols(v)) seen.set(c.toLowerCase(), c);
    for (const r of res.rows.slice(0, 20000)) for (const [k] of r.item?.fields ?? []) if (!seen.has(k.toLowerCase())) seen.set(k.toLowerCase(), k);
    return [...seen.values()];
  }

  /** The Columns button and its panel: tick fields to show, move them, reset. */
  private columnsMenu(v: SearchView, res: QResult<Ev>): HTMLElement {
    const current = this.columnsFor(v, res);
    const wrap = h('div', { class: 'ev-colmenu' });
    const btn = h('button', { type: 'button', class: 'btn small', 'aria-expanded': String(v.colsOpen), onclick: () => { v.colsOpen = !v.colsOpen; this.render(); } }, `Columns (${current.length})`);
    wrap.append(btn);
    if (!v.colsOpen) return wrap;
    const set = (cols: string[]) => {
      if (res.columns) {
        const keep = new Set(cols.map((c) => c.toLowerCase()));
        v.hiddenStat = new Set(res.columns.filter((c) => !keep.has(c.toLowerCase())).map((c) => c.toLowerCase()));
      } else v.userCols = cols;
      this.render();
    };
    const avail = this.availableCols(v, res);
    const on = new Set(current.map((c) => c.toLowerCase()));
    const find = h('input', { type: 'search', class: 'filter', placeholder: 'Find a field, Enter', 'aria-label': 'Find a field', value: v.colFind });
    const list = h('ul', { class: 'ev-collist' });
    const draw = () => {
      clear(list);
      v.colFind = find.value;
      const needle = find.value.trim().toLowerCase();
      // Shown columns first, in their order, then the rest A to Z.
      const order = [...current, ...avail.filter((c) => !on.has(c.toLowerCase())).sort((a, b) => a.localeCompare(b))];
      for (const c of order) {
        if (needle && !c.toLowerCase().includes(needle)) continue;
        const checked = on.has(c.toLowerCase());
        const idx = current.indexOf(c);
        const cb = h('input', { type: 'checkbox', checked });
        cb.addEventListener('change', () => set(checked ? current.filter((x) => x !== c) : [...current, c]));
        const move = (d: number) => {
          const next = current.slice();
          const j = idx + d;
          if (j < 0 || j >= next.length) return;
          [next[idx], next[j]] = [next[j], next[idx]];
          set(next);
        };
        list.append(h('li', {},
          h('label', {}, cb, h('span', { class: 'mono' }, c)),
          checked ? h('span', { class: 'ev-colmove' },
            h('button', { type: 'button', class: 'btn small ghost', 'aria-label': `Move ${c} left`, disabled: idx <= 0, onclick: () => move(-1) }, '↑'),
            h('button', { type: 'button', class: 'btn small ghost', 'aria-label': `Move ${c} right`, disabled: idx >= current.length - 1, onclick: () => move(1) }, '↓')) : null));
      }
    };
    find.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); draw(); } });
    find.addEventListener('search', draw);
    draw();
    wrap.append(h('div', { class: 'ev-colpanel', role: 'dialog', 'aria-label': 'Choose columns' },
      h('div', { class: 'ev-colhead' },
        find,
        h('button', { type: 'button', class: 'btn small ghost', onclick: () => { if (res.columns) v.hiddenStat.clear(); else v.userCols = undefined; this.render(); } }, 'Reset'),
        h('button', { type: 'button', class: 'btn small', onclick: () => { v.colsOpen = false; this.render(); } }, 'Done')),
      res.columns ? h('div', { class: 'muted small' }, 'Columns of this query result.') : h('div', { class: 'muted small' }, 'Kept for later searches. A query with | table chooses its own columns.'),
      list));
    return wrap;
  }

  private cell(r: QRow<Ev>, col: string): string {
    const lc = col.toLowerCase();
    const v = r.vals?.get(lc);
    if (v !== undefined) return v;
    if (!r.item) return '';
    if (lc === 'summary' && !r.item.map.has('summary')) return r.item.rec.error ?? summary(r.item);
    return r.item.map.get(lc) ?? '';
  }

  private resultsTable(v: SearchView, res: QResult<Ev>): HTMLElement {
    const box = h('div', { class: 'ev-table' });
    const cols = this.columnsFor(v, res);
    // Column filters (contains, Enter) and sorting work on top of the query result.
    let rows = res.rows;
    const filters = [...v.colFilters.entries()].filter(([, val]) => val.trim());
    if (filters.length) rows = rows.filter((r) => filters.every(([c, val]) => this.cell(r, c).toLowerCase().includes(val.trim().toLowerCase())));
    if (v.sort) {
      const { col, dir } = v.sort;
      rows = rows.slice().sort((a, b) => dir * cmpText(this.cell(a, col), this.cell(b, col)));
    }
    const pages = Math.max(1, Math.ceil(rows.length / PAGE));
    if (v.page >= pages) v.page = pages - 1;
    const slice = rows.slice(v.page * PAGE, (v.page + 1) * PAGE);
    const bar = h('div', { class: 'ev-tbar' },
      h('span', {}, filters.length ? `${fmtInt(rows.length)} of ${fmtInt(res.rows.length)} rows` : plural(res.rows.length, 'row')),
      res.transformed ? h('span', { class: 'muted' }, 'Statistics') : h('span', { class: 'muted' }, 'Click a row for all fields, XML and bytes'),
      this.columnsMenu(v, res),
      h('span', { class: 'pager' },
        pages > 1 ? [
          h('button', { type: 'button', class: 'btn small', disabled: v.page === 0, onclick: () => { v.page--; this.render(); } }, 'Previous'),
          h('span', { class: 'count' }, ` ${fmtInt(v.page * PAGE + 1)}–${fmtInt(Math.min(rows.length, (v.page + 1) * PAGE))} `),
          h('button', { type: 'button', class: 'btn small', disabled: v.page >= pages - 1, onclick: () => { v.page++; this.render(); } }, 'Next'),
        ] : null));
    box.append(bar);
    if (!res.rows.length) {
      box.append(h('p', { class: 'empty' }, v.kind === 'recovered' && !v.items.length ? 'No records were recovered from these logs.' : 'No results.'));
      return box;
    }
    const thead = h('thead', {},
      h('tr', {}, cols.map((c) => {
        const active = v.sort?.col === c;
        return h('th', { scope: 'col', 'aria-sort': active ? (v.sort!.dir === 1 ? 'ascending' : 'descending') : undefined },
          h('button', { type: 'button', onclick: () => { v.sort = active && v.sort!.dir === 1 ? { col: c, dir: -1 } : active ? null : { col: c, dir: 1 }; v.page = 0; this.render(); } }, c, active ? (v.sort!.dir === 1 ? ' ▲' : ' ▼') : ''));
      })),
      h('tr', { class: 'ev-colf' }, cols.map((c) => {
        const inp = h('input', { type: 'text', class: 'filter', 'aria-label': `Filter ${c} (contains, Enter)`, placeholder: 'contains…', value: v.colFilters.get(c) ?? '' });
        inp.addEventListener('keydown', (e) => {
          if (e.key !== 'Enter') return;
          e.preventDefault();
          for (const el of [...thead.querySelectorAll<HTMLInputElement>('.ev-colf input')]) v.colFilters.set(el.dataset.col!, el.value);
          v.page = 0;
          this.render();
        });
        inp.dataset.col = c;
        return h('th', {}, inp);
      })));
    const tbody = h('tbody');
    for (const r of slice) {
      const tr = h('tr', { class: r.item?.rec.error ? 'warn' : '' });
      for (const c of cols) {
        const val = this.cell(r, c);
        // Summary is shown in full (john, 2026-12-04); other long cells are cut with a tooltip.
        tr.append(h('td', { class: c === 'Summary' ? 'mono ev-sum' : 'mono', title: c !== 'Summary' && val.length > 60 ? val : undefined }, ...reveal(val)));
      }
      tbody.append(tr);
      const item = r.item;
      if (item) {
        tr.classList.add('clickable');
        tr.tabIndex = 0;
        const toggle = () => { if (v.open.has(item.id)) v.open.delete(item.id); else v.open.set(item.id, 'fields'); this.render(); };
        tr.addEventListener('click', toggle);
        tr.addEventListener('keydown', (e) => { if (e.key === 'Enter') toggle(); });
        const sub = v.open.get(item.id);
        if (sub) tbody.append(h('tr', { class: 'ev-detail-row' }, h('td', { colspan: String(cols.length) }, this.detail(v, item, sub))));
      }
    }
    const table = h('table', {}, thead, tbody);
    const wrap = h('div', { class: 'table-wrap full ev-twrap' }, table);
    // A horizontal scrollbar that stays at the bottom of the screen, kept in step with the table.
    const inner = h('div', { class: 'ev-hinner' });
    const hbar = h('div', { class: 'ev-hscroll', 'aria-label': 'Scroll the table sideways' }, inner);
    let syncing = false;
    hbar.addEventListener('scroll', () => { if (syncing) { syncing = false; return; } syncing = true; wrap.scrollLeft = hbar.scrollLeft; });
    wrap.addEventListener('scroll', () => { if (syncing) { syncing = false; return; } syncing = true; hbar.scrollLeft = wrap.scrollLeft; });
    const size = () => {
      inner.style.width = `${table.scrollWidth}px`;
      // An opened event stays in view while the table scrolls sideways.
      for (const d of wrap.querySelectorAll<HTMLElement>('.ev-detail')) d.style.width = `${wrap.clientWidth}px`;
      hbar.classList.toggle('hidden', table.scrollWidth <= wrap.clientWidth + 1);
    };
    requestAnimationFrame(size);
    new ResizeObserver(size).observe(wrap);
    box.append(wrap, hbar);
    return box;
  }

  private detail(v: SearchView, e: Ev, sub: Sub): HTMLElement {
    const log = this.art!.logs[e.log];
    const tabs = h('div', { class: 'ev-dtabs', role: 'tablist' }, (['fields', 'xml', 'hex'] as Sub[]).map((s) => h('button', {
      type: 'button', role: 'tab', class: `stab${s === sub ? ' on' : ''}`, 'aria-selected': String(s === sub),
      onclick: (ev: Event) => { ev.stopPropagation(); v.open.set(e.id, s); this.render(); },
    }, s === 'fields' ? 'Fields' : s === 'xml' ? 'XML' : 'Hex')));
    const head = h('div', { class: 'ev-dhead' }, h('b', {}, `Record ${e.rec.recordId} · ${log.file.name} · chunk ${e.rec.chunk} · offset 0x${e.rec.offset.toString(16).toUpperCase()} · ${fmtInt(e.rec.size)} bytes`),
      e.rec.recovered ? h('span', { class: 'warn' }, ` Recovered: ${e.rec.recovered.where}${e.rec.recovered.sameAsLive !== undefined ? ` (same bytes as live record ${e.rec.recovered.sameAsLive})` : ''}`) : null);
    let body: HTMLElement;
    if (sub === 'fields') {
      body = h('table', { class: 'mini ev-kv' }, h('tbody', {}, e.fields.map(([k, val]) => h('tr', {},
        h('td', { class: 'muted mono' }, k),
        h('td', { class: 'mono wrap' }, ...reveal(val)),
        h('td', { class: 'ev-addf-cell' }, h('button', { type: 'button', class: 'ev-addf', title: `Add ${k}=${val} to the search`, 'aria-label': `Add ${k} as a filter`, onclick: (ev: Event) => { ev.stopPropagation(); v.runQuery(addFilter(v.query, `${k}=${quote(val)}`)); this.render(); } }, '+ filter'))))));
    } else if (sub === 'xml') {
      let xml: string;
      try { xml = toXml(e.rec.tree()); } catch (err) { xml = `Could not decode: ${err instanceof Error ? err.message : String(err)}`; }
      body = h('pre', { class: 'hex ev-xml' }, xml);
    } else body = h('pre', { class: 'hex' }, hexDump(e.rec.bytes()));
    const wrap = h('div', { class: 'ev-detail' }, head, tabs, body);
    wrap.addEventListener('click', (ev) => ev.stopPropagation());
    return wrap;
  }

  // ---------- welcome and status ----------

  private welcome(): HTMLElement {
    const c = this.plugin.card;
    return h('div', { class: `welcome tone-${c.tone}` },
      h('span', { class: 'card-icon big' }, pathIcon(c.icon, 34)),
      h('h1', {}, 'Open Windows event logs'),
      h('p', {}, 'Select a whole Logs folder (C:\\Windows\\System32\\winevt\\Logs) or one or more .evtx files. Other files are listed but not parsed.'),
      h('div', { class: 'dropzone' },
        h('div', { class: 'choices' },
          h('button', { type: 'button', class: 'btn primary big', onclick: () => this.folderInput.click() }, icon('folder', 18), 'Select a folder'),
          h('button', { type: 'button', class: 'btn big', onclick: () => this.fileInput.click() }, icon('file', 18), 'Select files')),
        h('span', { class: 'muted' }, 'or drop files anywhere on this page'),
        h('div', { class: 'chips' }, c.accepts.map((x) => h('span', { class: 'chip' }, x)))),
      h('ul', { class: 'promises' },
        h('li', {}, 'Runs fully offline. The page blocks all network requests.'),
        h('li', {}, 'Evidence files are only read, never modified.'),
        h('li', {}, 'Only what is inside the file is shown, exactly as parsed.')));
  }

  private renderStatus() {
    clear(this.statusBar);
    if (!networkBlocked()) this.statusBar.append(h('span', { class: 'warn' }, '● Network policy missing'));
    this.statusBar.append(h('span', {}, 'Read-only'));
    const art = this.art;
    if (!art) return;
    this.statusBar.append(h('span', {}, `${plural(art.sources.length, 'file')} · SHA-256 per file`));
    const failed = art.sources.filter((s) => s.unchanged === false);
    if (failed.length) this.statusBar.append(h('span', { class: 'warn', title: failed.map((s) => s.file.path).join('\n') }, `CHECK FAILED: ${plural(failed.length, 'file')} changed while being read`));
  }
}

// ---------- helpers ----------

function countBy(list: Ev[], key: (e: Ev) => string | undefined): Map<string, number> {
  const m = new Map<string, number>();
  for (const e of list) {
    const k = key(e);
    if (k !== undefined && k !== '') m.set(k, (m.get(k) ?? 0) + 1);
  }
  return new Map([...m.entries()].sort((a, b) => b[1] - a[1]));
}

function bars(entries: [string, number][], onClick: (k: string) => void): HTMLElement {
  if (!entries.length) return h('p', { class: 'muted' }, 'None.');
  const max = Math.max(...entries.map(([, n]) => n));
  return h('div', { class: 'ev-dbars' }, entries.slice(0, 20).map(([k, n]) => h('button', { type: 'button', class: 'barrow', title: k, onclick: () => onClick(k) },
    h('span', { class: 'bl' }, k),
    h('span', { class: 'bt' }, widthBar(n / max)),
    h('span', { class: 'bv' }, fmtInt(n)))));
}

function widthBar(f: number): HTMLElement {
  const i = h('i');
  i.style.width = `${Math.max(1, f * 100)}%`;
  return i;
}

/** Text of EventData / UserData fields, "Name=value" joined, for the Summary column. */
function summary(e: Ev): string {
  const sys = new Set(['file', 'provider', 'providerguid', 'eventsourcename', 'eventid', 'qualifiers', 'version', 'level', 'task', 'opcode', 'keywords', 'timecreated', 'eventrecordid', 'activityid', 'relatedactivityid', 'processid', 'threadid', 'processorid', 'sessionid', 'kerneltime', 'usertime', 'processortime', 'channel', 'computer', 'userid', 'recordnumber', 'recordwritten', 'chunk', 'offset', 'recoveredfrom', 'decodeerror']);
  return e.fields.filter(([k, v]) => !sys.has(k.toLowerCase()) && v !== '').map(([k, v]) => `${k}=${v}`).join('  ');
}

function cmpText(a: string, b: string): number {
  if (a === b) return 0;
  if (a === '') return 1;
  if (b === '') return -1;
  const na = Number(a);
  const nb = Number(b);
  if (!Number.isNaN(na) && !Number.isNaN(nb)) return na - nb;
  return a < b ? -1 : 1;
}

/** Add a term to the search part of a query (before the first pipe). */
function addFilter(q: string, term: string): string {
  const t = q.trim();
  const cut = t.indexOf('|');
  const search = (cut >= 0 ? t.slice(0, cut) : t).trim();
  const rest = cut >= 0 ? ' ' + t.slice(cut) : '';
  return `${search && search !== '*' ? `${search} ` : ''}${term}${rest}`;
}

/** Bar size for the histogram: about 40 to 120 bars over the range. */
function pickSpan(first: string, last: string): { minutes: number; label: string } {
  const p = (s: string) => {
    const m = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})/.exec(s);
    return m ? Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5]) / 60000 : 0;
  };
  const range = Math.max(1, p(last) - p(first));
  const opts: [number, string][] = [[1, 'minute'], [5, '5 minutes'], [15, '15 minutes'], [60, 'hour'], [360, '6 hours'], [1440, 'day'], [10080, 'week'], [43200, '30 days'], [525600, '365 days']];
  for (const [m, label] of opts) if (range / m <= 120) return { minutes: m, label };
  return { minutes: 525600, label: '365 days' };
}

function addMinutes(text: string, minutes: number): string {
  const m = /^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2})/.exec(text)!;
  const d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5]) + minutes * 60000).toISOString();
  return `${d.slice(0, 10)} ${d.slice(11, 16)}`;
}

function queryHelp(): HTMLElement {
  const rows: [string, string][] = [
    ['4624', 'Bare word: any field contains it'],
    ['EventID=4624', 'Field equals (numbers as numbers, text ignores case)'],
    ['TargetUserName=adm*', 'Wildcards * and ?'],
    ['EventID!=4634', 'Not equal (also true when the field is missing)'],
    ['Level<=3   EventRecordID>500', 'Compare: < <= > >= (numbers, or text order for dates)'],
    ['EventID IN (4624,4625)', 'Any of a list'],
    ['A AND B   A OR B   NOT A   ( )', 'Combine; a space means AND'],
    ['"cmd.exe /c"', 'Exact phrase in any field'],
    ['File=System.evtx   Channel=Security', 'Built-in fields: File, Channel, Provider, Computer, TimeCreated, …'],
    ['| where LogonType=10', 'Filter again after earlier steps'],
    ['| table TimeCreated, EventID, ImagePath', 'Choose columns'],
    ['| fields - Keywords', 'Hide columns'],
    ['| sort -TimeCreated, EventID', 'Sort (minus = descending)'],
    ['| head 50   | tail 50', 'First or last N rows'],
    ['| dedup TargetUserName, IpAddress', 'Keep the first row per value set'],
    ['| stats count, dc(IpAddress), min(TimeCreated) by TargetUserName', 'Group: count, dc, min, max, values, first, last, sum, avg'],
    ['| top 10 ProcessName   | rare ProcessName', 'Most or least common values'],
    ['| timeline span=1h', 'Counts per span of TimeCreated (m, h, d)'],
    ['| rex field=CommandLine "(?<url>https?://\\S+)"', 'Pull a new field out with a regex (display only)'],
  ];
  return h('table', { class: 'mini' }, h('tbody', {}, rows.map(([a, b]) => h('tr', {}, h('td', { class: 'mono' }, a), h('td', {}, b)))));
}
