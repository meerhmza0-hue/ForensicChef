import type { ArtifactPlugin, Column, EvidenceFile, ResultTable, Row } from '../core/plugin';
import { context, fromFile, loadEvidence, verifySources } from '../core/loader';
import { clear, h, icon, pathIcon, showProgress } from './dom';
import { brandLink, networkBlocked } from './chrome';
import { themeToggle } from './theme';
import { hasValues, splitTz, tablesZones, tzBanner, tzChip, tzLabel } from './tz';
import { attachSoftware, sortFiles, SrumArtifact } from '../plugins/srum';
import { oleToString, type AppSummary, type SrumRow, type SrumTable } from '../plugins/srum/model';
import { KNOWN_TABLES } from '../plugins/srum/tables';
import { cpuPerDay, firstSeenRecently, GUID, networksUsed, remoteAndVpn, tableByGuid } from '../plugins/srum/dashboard';
import { filetimeToString } from '../core/time';
import { compileFilters, filterBar, noFilters, type Filters } from './filters';

/**
 * SRUM tool page with two tabs (john's design, 2026-11-28):
 *   Dashboard  a quick look and plain findings
 *   Data       SRUM categories in one row; the selected one's records below
 * Only the data table is shown in Data (no decoded or hex pane).
 */

const PAGE = 500;

type Tab = 'dashboard' | 'data';

/** A Data tab category: a SRUM table (by index) or one of the extra views. */
type Cat = { kind: 'table'; index: number } | { kind: 'extra'; id: 'apps' | 'users' | 'idmap' | 'deleted' | 'info' };

const EXTRA_LABELS: Record<string, string> = {
  apps: 'All apps and services',
  users: 'Users',
  idmap: 'ID map (SruDbIdMapTable)',
  deleted: 'Deleted records',
  info: 'Database information',
};

export class SrumApp {
  private life = new AbortController();
  private art?: SrumArtifact;
  private tab: Tab = 'dashboard';
  private cat?: Cat;
  private moreOpen = false;
  // Data filters
  private filters: Filters = noFilters();
  private appFilter = '';
  private userFilter = '';
  private from = '';
  private to = '';
  private sort: { key: string; dir: 1 | -1 } | null = null;
  private page = 0;
  private extraCache = new Map<string, ResultTable>();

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
    this.extraCache.clear();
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
    this.tabBar = h('nav', { class: 'srum-tabs', role: 'tablist', 'aria-label': 'SRUM views' });
    this.content = h('section', { class: 'srum-content', 'aria-live': 'polite' });
    this.statusBar = h('footer', { class: 'status' });
    this.busy = h('div', { class: 'busy hidden', role: 'status' });
    this.overlay = h('div', { class: 'drop hidden' }, h('div', {}, 'Drop SRUDB.dat (and SOFTWARE, optional)'), h('small', {}, 'Files are read in this browser only'));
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
    window.addEventListener('click', (e) => {
      if (this.moreOpen && !(e.target as Element).closest?.('.more-wrap')) { this.moreOpen = false; this.renderChips(); }
    }, { signal });
  }

  /** Show a step description with a progress bar (indeterminate when no fraction is given). */
  private setBusy(msg: string, fraction?: number) {
    showProgress(this.busy, msg, fraction);
  }

  private toast(msg: string, tone: 'ok' | 'warn') {
    const t = h('div', { class: `toast ${tone}`, role: 'status' }, msg);
    this.root.append(t);
    setTimeout(() => t.remove(), 9000);
  }

  // ---------- loading ----------

  private async open(files: EvidenceFile[]) {
    this.setBusy(`Reading ${files.length} file${files.length === 1 ? '' : 's'}…`);
    await new Promise((r) => setTimeout(r, 30));
    try {
      const { ese, software, other } = await sortFiles(files);
      const msgs: string[] = [];
      if (ese.length) {
        const res = await loadEvidence([this.plugin], [ese[0], ...software], (m, f) => this.setBusy(m, f));
        if (this.life.signal.aborted) return;
        if (res.errors.length) {
          msgs.push(`Could not open ${res.errors.map((e) => `${e.file.name}: ${e.message}`).join('; ')}`);
        }
        const art = res.opened[0] as SrumArtifact | undefined;
        if (art) {
          this.art = art;
          this.extraCache.clear();
          this.tab = 'dashboard';
          this.cat = undefined;
          this.resetFilters();
          const p = art.model.pairing;
          if (p && !p.matchedSids) msgs.push('SOFTWARE hive did not match this SRUM database (no shared user SIDs), so no user names were added');
        }
        if (ese.length > 1) msgs.push(`${ese.length - 1} more database file${ese.length > 2 ? 's' : ''} skipped: open one SRUM database at a time`);
      } else if (software.length) {
        if (!this.art) {
          msgs.push('Open SRUDB.dat first, or together with the SOFTWARE hive.');
        } else {
          this.setBusy('Reading SOFTWARE hive…');
          const m = await attachSoftware(this.art, software, context);
          await verifySources(this.art);
          this.extraCache.clear();
          if (/different computer/.test(m)) msgs.push(m);
        }
      }
      if (other.length) msgs.push(`${other.length} other file${other.length === 1 ? '' : 's'} skipped (not a SRUM database or SOFTWARE hive)`);
      // Only problems and skipped files get a pop-up; a successful open shows nothing.
      if (msgs.length) this.toast(msgs.join(' · '), 'warn');
    } catch (e) {
      this.toast(e instanceof Error ? e.message : String(e), 'warn');
    } finally {
      this.setBusy('');
      this.render();
    }
  }

  private resetFilters() {
    this.filters = noFilters();
    this.appFilter = '';
    this.userFilter = '';
    this.from = '';
    this.to = '';
    this.sort = null;
    this.page = 0;
  }

  // ---------- navigation ----------

  private mainTables(): SrumTable[] {
    const m = this.art?.model;
    if (!m) return [];
    // Order as in SrumECmd's summary.
    const order = ['Energy Usage', 'AppTimelineProvider', 'vfuprov', 'App Resource Usage', 'Network Connection', 'Network Usage', 'Push Notification'];
    return order.map((n) => m.tables.find((t) => t.known?.main && t.name === n)).filter((t): t is SrumTable => !!t);
  }

  private moreItems(): { cat: Cat; label: string; count?: number }[] {
    const m = this.art!.model;
    const out: { cat: Cat; label: string; count?: number }[] = [];
    for (const t of m.tables) if (!t.known?.main) out.push({ cat: { kind: 'table', index: t.index }, label: t.name, count: t.rows.length });
    out.push({ cat: { kind: 'extra', id: 'apps' }, label: EXTRA_LABELS.apps, count: m.apps().length });
    out.push({ cat: { kind: 'extra', id: 'users' }, label: EXTRA_LABELS.users, count: m.users().length });
    out.push({ cat: { kind: 'extra', id: 'deleted' }, label: EXTRA_LABELS.deleted, count: m.tables.reduce((n, t) => n + t.deletedRows.length, 0) });
    out.push({ cat: { kind: 'extra', id: 'idmap' }, label: EXTRA_LABELS.idmap, count: m.ids.size });
    out.push({ cat: { kind: 'extra', id: 'info' }, label: EXTRA_LABELS.info });
    return out;
  }

  /** Open the Data tab on a category, optionally filtered to one app. */
  private openData(cat: Cat, appId?: number) {
    this.tab = 'data';
    this.cat = cat;
    this.moreOpen = false;
    this.resetFilters();
    if (appId !== undefined) this.appFilter = String(appId);
    this.render();
    window.scrollTo(0, 0);
  }

  /** Data tab for one app: the main table where it has the most records. */
  private openApp(a: AppSummary, prefer?: string) {
    const tables = [...a.perTable.keys()];
    const t = (prefer && tables.find((x) => x.known?.guid === prefer)) || tables.sort((x, y) => (a.perTable.get(y) ?? 0) - (a.perTable.get(x) ?? 0))[0];
    if (t) this.openData({ kind: 'table', index: t.index }, a.id);
  }

  private sameCat(a?: Cat, b?: Cat) {
    if (!a || !b) return false;
    return a.kind === 'table' && b.kind === 'table' ? a.index === b.index : a.kind === 'extra' && b.kind === 'extra' && a.id === b.id;
  }

  // ---------- render ----------

  private render() {
    this.renderTabs();
    clear(this.content);
    if (!this.art) this.content.append(this.welcome());
    else if (this.tab === 'dashboard') this.content.append(this.dashboard());
    else this.content.append(...this.dataTab());
    this.renderStatus();
  }

  private renderTabs() {
    clear(this.tabBar);
    this.tabBar.classList.toggle('hidden', !this.art);
    for (const [id, label] of [['dashboard', 'Dashboard'], ['data', 'Data']] as [Tab, string][]) {
      this.tabBar.append(h('button', {
        type: 'button',
        role: 'tab',
        class: `stab${this.tab === id ? ' on' : ''}`,
        'aria-selected': String(this.tab === id),
        onclick: () => {
          this.tab = id;
          if (id === 'data' && !this.cat) {
            const first = this.mainTables()[0];
            this.cat = first ? { kind: 'table', index: first.index } : { kind: 'extra', id: 'info' };
          }
          this.render();
        },
      }, label));
    }
  }

  // ---------- dashboard ----------

  private dashboard(): HTMLElement {
    const art = this.art!;
    const m = art.model;
    const [lo, hi] = m.range();
    const days = Number.isFinite(lo) ? Math.round(hi - lo) : 0;
    const users = m.users();
    const localUsers = users.filter((u) => /^S-1-5-21-/.test(m.userSid(u.id)));
    const apps = m.apps();
    const deleted = m.tables.reduce((n, t) => n + t.deletedRows.length, 0);
    const hd = m.db.header;

    const card = (title: string, ...body: (Node | string | null)[]) => h('div', { class: 'dbox' }, h('h3', {}, title), ...body);
    const link = (label: string, fn: () => void, title?: string) => h('button', { type: 'button', class: 'linkish', title: title ?? '', onclick: fn }, label);

    const summary = h('div', { class: 'dgrid g4' },
      card('Database', h('div', { class: 'big' }, art.title), h('div', { class: 'sub' }, fmtBytes(art.sources[0].file.size) + (hd.state === 3 ? '' : ` · ${hd.stateName.toLowerCase()}`))),
      card('Data covers', h('div', { class: 'big mid' }, Number.isFinite(lo) ? oleToString(lo) : '—', Number.isFinite(lo) ? tzChip('utc') : null),
        h('div', { class: 'sub' }, Number.isFinite(hi) ? `to ${oleToString(hi)} · ${days} days` : '')),
      card('Users', h('div', { class: 'big' }, link(fmtInt(users.length), () => this.openData({ kind: 'extra', id: 'users' }))),
        h('div', { class: 'sub' }, `${localUsers.length} local or domain account${localUsers.length === 1 ? '' : 's'}, ${users.length - localUsers.length} system and service`)),
      card('Apps and services', h('div', { class: 'big' }, link(fmtInt(apps.length), () => this.openData({ kind: 'extra', id: 'apps' }))),
        h('div', { class: 'sub' }, deleted ? h('span', {}, link(`${fmtInt(deleted)} deleted records`, () => this.openData({ kind: 'extra', id: 'deleted' })), ' also found') : 'No deleted records found')),
    );

    const counts = h('div', { class: 'counts' });
    for (const t of this.mainTables()) counts.append(link(t.name, () => this.openData({ kind: 'table', index: t.index })), h('span', {}, fmtInt(t.rows.length)));

    const topBars = (key: 'received' | 'sent') => {
      const list = apps.filter((a) => a[key] > 0).sort((a, b) => b[key] - a[key]).slice(0, 8);
      const max = list[0]?.[key] || 1;
      const box = h('div', { class: 'bars' });
      for (const a of list) {
        box.append(h('button', { type: 'button', class: 'barrow', title: `${m.appLabel(a.id)}\n${fmtInt(a[key])} bytes`, onclick: () => this.openApp(a, GUID.network) },
          h('span', { class: 'bl' }, a.label), h('span', { class: 'bt' }, barFill((a[key] / max) * 100)), h('span', { class: 'bv' }, fmtBytes(a[key]))));
      }
      if (!list.length) box.append(h('p', { class: 'muted' }, 'No network usage records.'));
      return box;
    };

    const nets = networksUsed(m);
    const conn = tableByGuid(m, GUID.connection);
    const netTable = h('table', { class: 'mini' },
      h('thead', {}, h('tr', {}, h('th', {}, 'Interface'), h('th', {}, 'Profile id'), h('th', {}, 'Records'), h('th', {}, 'Connected (total)'), h('th', {}, 'Latest connect start', tzChip('utc')))),
      h('tbody', {}, nets.slice(0, 8).map((u) => h('tr', {},
        h('td', {}, u.ifType), h('td', {}, String(u.profileId)), h('td', {}, fmtInt(u.rows)),
        h('td', { title: `${fmtInt(u.connectedSeconds)} seconds` }, fmtSeconds(u.connectedSeconds)), h('td', { class: 'mono' }, filetimeToString(u.lastStart))))));

    // Findings
    const recent = firstSeenRecently(m, 7);
    const remote = remoteAndVpn(m);
    const sentMore = apps.filter((a) => a.sent > a.received && a.sent > 0);
    const topUser = users.find((u) => /^S-1-5-21-/.test(m.userSid(u.id))) ?? users[0];
    const appList = (list: AppSummary[], extra?: (a: AppSummary) => string) => h('ul', { class: 'flist' }, list.slice(0, 50).map((a) => h('li', {},
      link(a.label, () => this.openApp(a), m.appLabel(a.id)), extra ? h('span', { class: 'muted' }, ` ${extra(a)}`) : null)),
      list.length > 50 ? h('li', { class: 'muted' }, `and ${list.length - 50} more`) : null);
    const finding = (label: string, count: number, body: HTMLElement | null, note?: string) =>
      h('details', { class: 'finding' }, h('summary', {}, label, ': ', h('b', {}, fmtInt(count)), note ? h('span', { class: 'muted' }, ` ${note}`) : null), body);
    const findings = h('div', { class: 'findings' },
      finding('Apps first seen in the last 7 days of data', recent.length, appList(recent, (a) => `first seen ${oleToString(a.first)} UTC`)),
      finding('Remote access and VPN tools seen', remote.length, h('ul', { class: 'flist' }, remote.map((r) => h('li', {}, h('b', {}, r.tool), ': ', link(r.app.label, () => this.openApp(r.app), m.appLabel(r.app.id)), h('span', { class: 'muted' }, ` last seen ${oleToString(r.app.last)} UTC`)))), '(program name match only)'),
      finding('Apps that sent more data than they received', sentMore.length, appList(sentMore.sort((a, b) => b.sent - a.sent), (a) => `sent ${fmtBytes(a.sent)}, received ${fmtBytes(a.received)}`)),
      deleted ? finding('Deleted records still in the file', deleted, h('p', {}, link('Open deleted records', () => this.openData({ kind: 'extra', id: 'deleted' })))) : null,
      topUser ? h('div', { class: 'finding plain' }, 'Most active user: ', h('b', {}, m.userLabel(topUser.id)), h('span', { class: 'muted' }, ` (${fmtInt(topUser.rows)} records)`)) : null,
    );

    return h('div', { class: 'dash' },
      h('div', { class: 'tznote' }, tzChip('utc'), ' Times are stored by Windows as UTC.'),
      summary,
      h('div', { class: 'dgrid g2' },
        card('Record counts', counts),
        card('CPU use per day', this.cpuChart(), h('div', { class: 'sub' }, 'ForegroundCycleTime + BackgroundCycleTime from App Resource Usage, all apps, per UTC day. SRUM stores CPU cycles, not a percentage. Hover a bar for that day\'s top apps.')),
        card('Top apps by data received', topBars('received')),
        card('Top apps by data sent', topBars('sent')),
        card('Networks used', nets.length ? netTable : h('p', { class: 'muted' }, 'No network connection records.'), conn ? h('div', { class: 'sub' }, link('Open Network Connection records', () => this.openData({ kind: 'table', index: conn.index }))) : null),
        card('Findings (facts only, no verdicts)', findings),
      ),
    );
  }

  private cpuChart(): HTMLElement | SVGElement {
    const m = this.art!.model;
    const days = cpuPerDay(m);
    if (!days.length) return h('p', { class: 'muted' }, 'No App Resource Usage records.');
    const W = 600;
    const H = 150;
    const padL = 54;
    const padB = 20;
    const max = Math.max(...days.map((d) => d.cycles)) || 1;
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    svg.setAttribute('class', 'cpu');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'CPU cycles per day');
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
      el('text', { x: String(padL - 6), y: String(y + 3), 'text-anchor': 'end', class: 'ax' }, fmtCycles(max * f));
    }
    const bw = (W - padL) / days.length;
    days.forEach((d, i) => {
      const hgt = (d.cycles / max) * plotH;
      const r = el('rect', { x: (padL + i * bw + bw * 0.12).toFixed(1), y: (8 + plotH - hgt).toFixed(1), width: Math.max(1, bw * 0.76).toFixed(1), height: Math.max(d.cycles ? 1 : 0, hgt).toFixed(1), class: 'bar' });
      const t = document.createElementNS(ns, 'title');
      t.textContent = `${d.day} (UTC day)\n${fmtInt(d.cycles)} cycles` + (d.top.length ? '\nTop apps:\n' + d.top.map(([id, c]) => `  ${m.ids.get(id)?.short || m.appLabel(id)}: ${fmtCycles(c)}`).join('\n') : '\nNo records this day');
      r.append(t);
    });
    const labelAt = [0, Math.floor(days.length / 2), days.length - 1];
    for (const i of [...new Set(labelAt)]) {
      el('text', { x: (padL + i * bw + bw / 2).toFixed(1), y: String(H - 4), 'text-anchor': i === 0 ? 'start' : i === days.length - 1 ? 'end' : 'middle', class: 'ax' }, days[i].day);
    }
    return svg as unknown as SVGElement;
  }

  // ---------- data tab ----------

  private chips!: HTMLElement;

  private dataTab(): HTMLElement[] {
    this.chips = h('div', { class: 'cats' });
    this.renderChips();
    const out: HTMLElement[] = [this.chips];
    const cat = this.cat!;
    if (cat.kind === 'table') {
      const t = this.art!.model.tables.find((x) => x.index === cat.index);
      if (t) out.push(...this.tableView(t));
    } else {
      out.push(...this.extraView(cat.id));
    }
    return out;
  }

  private renderChips() {
    if (!this.chips) return;
    clear(this.chips);
    for (const t of this.mainTables()) {
      const cat: Cat = { kind: 'table', index: t.index };
      this.chips.append(h('button', { type: 'button', class: `cat-chip${this.sameCat(cat, this.cat) ? ' on' : ''}`, title: t.known?.description ?? '', onclick: () => this.openData(cat) },
        t.name, h('b', {}, fmtInt(t.rows.length))));
    }
    const items = this.moreItems();
    const inMore = items.find((x) => this.sameCat(x.cat, this.cat));
    const wrap = h('div', { class: 'more-wrap' });
    wrap.append(h('button', { type: 'button', class: `cat-chip more${inMore ? ' on' : ''}`, 'aria-expanded': String(this.moreOpen), onclick: () => { this.moreOpen = !this.moreOpen; this.renderChips(); } },
      inMore ? inMore.label : 'More', ' ▾'));
    if (this.moreOpen) {
      wrap.append(h('ul', { class: 'more-menu', role: 'menu' }, items.map((x) => h('li', {}, h('button', { type: 'button', role: 'menuitem', class: this.sameCat(x.cat, this.cat) ? 'on' : '', onclick: () => this.openData(x.cat) },
        h('span', {}, x.label), x.count !== undefined ? h('b', {}, fmtInt(x.count)) : null)))));
    }
    this.chips.append(wrap);
  }

  private columnsFor(t: SrumTable): Column[] {
    const cols: Column[] = [];
    const lead = ['AutoIncId', 'TimeStamp'];
    for (const k of lead) {
      const c = t.columns.find((x) => x.key === k);
      if (c) cols.push({ key: c.key, label: c.label, mono: c.mono });
    }
    if (t.linksApps) {
      cols.push({ key: '@app', label: 'App' });
      // Split out of "!!name!date!hash!rest" ids, as SrumECmd does (ExeInfoDescription, ExeTimestamp).
      if (t.exeColumns.desc) cols.push({ key: '@appdesc', label: 'App description' });
      if (t.exeColumns.ts) cols.push({ key: '@appts', label: 'App timestamp (UTC)', mono: true });
      cols.push({ key: '@user', label: 'User' });
    }
    for (const c of t.columns) if (!lead.includes(c.key)) cols.push({ key: c.key, label: c.label, mono: c.mono });
    return cols;
  }

  private tableView(t: SrumTable): HTMLElement[] {
    const m = this.art!.model;
    const cols = this.columnsFor(t);
    const notes = [...(t.known?.notes ?? [])];
    if (t.linksApps) notes.push('App and User are looked up from AppId and UserId in SruDbIdMapTable. AppId and UserId are also shown as stored.');
    if (t.linksApps && (t.exeColumns.ts || t.exeColumns.desc)) notes.push('Some app ids are stored as "!!name!date!hash!description". As in SrumECmd, the name is shown as App, the date as App timestamp (UTC) and any text after the hash as App description. The full stored text is under More, ID map.');
    const head = h('div', { class: 'pathbar' }, h('h1', {}, t.name), h('div', { class: 'sub' }, `${t.ese.name}${t.known ? ' · ' + t.known.description : ''}`));
    const out: HTMLElement[] = [head];
    if (notes.length) out.push(h('ul', { class: 'notes' }, notes.map((n) => h('li', {}, n))));
    const probe: ResultTable = { title: '', columns: cols, rows: t.rows.slice(0, 200).map((r) => ({ key: r.key, cells: t.cells(r) })) };
    const banner = tzBanner(tablesZones(probe));
    if (banner) out.push(banner);

    // Filters
    const extra: HTMLElement[] = [];
    if (t.linksApps) {
      const appSel = h('select', { class: 'sel', 'aria-label': 'Filter by app' }, h('option', { value: '' }, `App: any (${fmtInt(t.byApp.size)})`));
      const appIds = [...t.byApp.keys()].sort((a, b) => (m.ids.get(a)?.short || m.appLabel(a)).localeCompare(m.ids.get(b)?.short || m.appLabel(b)));
      for (const id of appIds) {
        const label = m.ids.get(id)?.short || m.appLabel(id);
        const o = h('option', { value: String(id), title: m.appLabel(id) }, `${label} (${fmtInt(t.byApp.get(id)!.length)})`);
        if (String(id) === this.appFilter) o.selected = true;
        appSel.append(o);
      }
      appSel.addEventListener('change', () => { this.appFilter = appSel.value; this.page = 0; this.renderRows(t, cols); });
      const userSel = h('select', { class: 'sel', 'aria-label': 'Filter by user' }, h('option', { value: '' }, 'User: any'));
      for (const uid of [...t.byUser.keys()].sort((a, b) => (t.byUser.get(b)!.length - t.byUser.get(a)!.length))) {
        const o = h('option', { value: String(uid) }, `${m.userLabel(uid)} (${fmtInt(t.byUser.get(uid)!.length)})`);
        if (String(uid) === this.userFilter) o.selected = true;
        userSel.append(o);
      }
      userSel.addEventListener('change', () => { this.userFilter = userSel.value; this.page = 0; this.renderRows(t, cols); });
      extra.push(appSel, userSel);
    }
    if (t.ese.column('TimeStamp')) {
      const mk = (label: string, val: string, set: (v: string) => void) => {
        const i = h('input', { type: 'date', class: 'date', value: val, 'aria-label': label });
        i.addEventListener('change', () => { set(i.value); this.page = 0; this.renderRows(t, cols); });
        return h('label', { class: 'muted small' }, label, ' ', i);
      };
      extra.push(mk('From', this.from, (v) => { this.from = v; }), mk('To', this.to, (v) => { this.to = v; }), h('span', { class: 'muted small' }, '(UTC days)'));
    }
    extra.push(h('span', { class: 'count' }), h('span', { class: 'pager' }));
    out.push(filterBar({
      columns: cols.map((x) => ({ key: x.key, label: splitTz(x.label).text })),
      filters: this.filters,
      onApply: (f) => { this.filters = f; this.page = 0; this.render(); },
      extra,
    }), h('div', { class: 'table-wrap full' }));
    queueMicrotask(() => this.renderRows(t, cols));
    return out;
  }

  private filteredSrumRows(t: SrumTable): SrumRow[] {
    let rows = this.appFilter ? t.byApp.get(Number(this.appFilter)) ?? [] : t.rows;
    if (this.userFilter) rows = rows.filter((r) => String(r.userId) === this.userFilter);
    if (this.from || this.to) {
      rows = rows.filter((r) => {
        const d = Number.isNaN(r.ts) ? '' : oleToString(r.ts).slice(0, 10);
        return !!d && (!this.from || d >= this.from) && (!this.to || d <= this.to);
      });
    }
    const test = compileFilters(this.filters);
    if (test) rows = rows.filter((r) => { const c = t.cells(r); return test((k) => c[k] ?? '', () => Object.values(c).join('\u0001')); });
    if (this.sort) {
      const { key, dir } = this.sort;
      rows = rows.slice().sort((a, b) => dir * cmp(t.cells(a)[key] ?? '', t.cells(b)[key] ?? ''));
    }
    return rows;
  }

  private renderRows(t: SrumTable, cols: Column[]) {
    const rows = this.filteredSrumRows(t);
    this.paint({ title: t.name, columns: cols, rows: [] }, rows.length, t.rows.length, (from, to) => rows.slice(from, to).map((r) => ({ key: r.key, cells: t.cells(r) })), () => this.renderRows(t, cols));
  }

  /** Draw the current page of a table plus its count and pager. */
  private paint(t: ResultTable, total: number, all: number, pageRows: (from: number, to: number) => Row[], redraw: () => void) {
    const pages = Math.max(1, Math.ceil(total / PAGE));
    if (this.page >= pages) this.page = pages - 1;
    const slice = pageRows(this.page * PAGE, (this.page + 1) * PAGE);
    const wrap = this.content.querySelector('.table-wrap');
    if (wrap) {
      clear(wrap);
      wrap.append(this.renderTable(t, slice, all, redraw));
    }
    const count = this.content.querySelector('.count');
    if (count) count.textContent = total === all ? `${fmtInt(all)} records` : `${fmtInt(total)} of ${fmtInt(all)} records`;
    const pager = this.content.querySelector('.pager');
    if (pager) {
      clear(pager);
      if (pages > 1) {
        pager.append(
          h('button', { type: 'button', class: 'btn small', disabled: this.page === 0, onclick: () => { this.page--; redraw(); } }, 'Previous'),
          h('span', { class: 'count' }, ` ${fmtInt(this.page * PAGE + 1)}–${fmtInt(Math.min(total, (this.page + 1) * PAGE))} `),
          h('button', { type: 'button', class: 'btn small', disabled: this.page >= pages - 1, onclick: () => { this.page++; redraw(); } }, 'Next'),
        );
      }
    }
  }

  private renderTable(t: ResultTable, rows: Row[], all: number, redraw: () => void): HTMLElement {
    if (!all) return h('p', { class: 'empty' }, 'Nothing to show here.');
    if (!rows.length) return h('p', { class: 'empty' }, 'No records match the filters.');
    const probe: ResultTable = { ...t, rows };
    const thead = h('thead', {}, h('tr', {}, t.columns.map((c) => {
      const active = this.sort?.key === c.key;
      return h('th', { scope: 'col', 'aria-sort': active ? (this.sort!.dir === 1 ? 'ascending' : 'descending') : undefined },
        h('button', {
          type: 'button',
          onclick: () => {
            this.sort = active && this.sort!.dir === 1 ? { key: c.key, dir: -1 } : active ? null : { key: c.key, dir: 1 };
            this.page = 0;
            redraw();
          },
        }, hasValues(probe, c.key) ? tzLabel(c.label, c.tz) : splitTz(c.label).text, active ? (this.sort!.dir === 1 ? ' ▲' : ' ▼') : ''));
    })));
    const tbody = h('tbody');
    for (const r of rows) {
      const tr = h('tr', { class: r.tone || '' });
      if (r.goto?.artifactId === 'app') {
        const id = Number(r.goto.nodeId);
        tr.classList.add('clickable');
        tr.title = 'Open this app\'s records';
        tr.addEventListener('click', () => { const a = this.art?.model.apps().find((x) => x.id === id); if (a) this.openApp(a); });
      }
      for (const c of t.columns) {
        const v = r.cells[c.key] ?? '';
        const shown = v.length > 300 ? v.slice(0, 300) + ' …' : v;
        tr.append(h('td', { class: c.mono ? 'mono' : '', title: v.length > 60 ? v.slice(0, 2000) : undefined }, shown));
      }
      tbody.append(tr);
    }
    return h('table', {}, thead, tbody);
  }

  // ---------- extra views (More menu) ----------

  private extraView(id: string): HTMLElement[] {
    let t = this.extraCache.get(id);
    if (!t) {
      t = id === 'apps' ? this.appsResult() : id === 'users' ? this.usersResult() : id === 'idmap' ? this.idMapResult() : id === 'deleted' ? this.deletedResult() : this.infoResult();
      this.extraCache.set(id, t);
    }
    const out: HTMLElement[] = [h('div', { class: 'pathbar' }, h('h1', {}, t.title), t.subtitle ? h('div', { class: 'sub' }, t.subtitle) : null)];
    if (t.notes?.length) out.push(h('ul', { class: 'notes' }, t.notes.map((n) => h('li', {}, n))));
    const banner = tzBanner(tablesZones(t));
    if (banner) out.push(banner);
    const tt = t;
    const redraw = () => {
      const test = compileFilters(this.filters);
      let rows = test ? tt.rows.filter((r) => test((k) => r.cells[k] ?? '', () => Object.values(r.cells).join('\u0001'))) : tt.rows;
      if (this.sort) {
        const { key, dir } = this.sort;
        rows = rows.slice().sort((a, b) => dir * cmp(a.cells[key] ?? '', b.cells[key] ?? ''));
      }
      this.paint(tt, rows.length, tt.rows.length, (a, b) => rows.slice(a, b), redraw);
    };
    out.push(filterBar({
      columns: tt.columns.map((x) => ({ key: x.key, label: splitTz(x.label).text })),
      filters: this.filters,
      onApply: (f) => { this.filters = f; this.page = 0; this.render(); },
      extra: [h('span', { class: 'count' }), h('span', { class: 'pager' })],
    }), h('div', { class: 'table-wrap full' }));
    queueMicrotask(redraw);
    return out;
  }

  private appsResult(): ResultTable {
    const m = this.art!.model;
    const apps = m.apps().slice().sort((a, b) => b.received - a.received || b.rows - a.rows);
    return {
      title: 'All apps and services',
      subtitle: `${apps.length} apps and services that appear in SRUM tables`,
      notes: ['Totals are added up by ForensicChef from the records of each table. First seen and Last seen are the earliest and latest TimeStamp of those records. Click a row to open its records.'],
      columns: [
        { key: 'name', label: 'Name' },
        { key: 'type', label: 'Type' },
        { key: 'id', label: 'AppId' },
        { key: 'sent', label: 'Bytes sent' },
        { key: 'received', label: 'Bytes received' },
        { key: 'focus', label: 'In focus (seconds)' },
        { key: 'rows', label: 'Records' },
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
          first: Number.isFinite(a.first) ? oleToString(a.first) : '',
          last: Number.isFinite(a.last) ? oleToString(a.last) : '',
          full: m.appLabel(a.id),
        },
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
      notes: ['Records, Apps, First seen and Last seen are counted by ForensicChef from all SRUM tables.'],
      columns: [
        { key: 'id', label: 'UserId' },
        { key: 'sid', label: 'SID', mono: true },
        { key: 'name', label: 'Name' },
        { key: 'profile', label: 'Profile path (SOFTWARE)' },
        { key: 'rows', label: 'Records' },
        { key: 'apps', label: 'Apps' },
        { key: 'first', label: 'First seen (UTC)', mono: true },
        { key: 'last', label: 'Last seen (UTC)', mono: true },
      ],
      rows: m.users().map((u) => {
        const sid = m.userSid(u.id);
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
        };
      }),
    };
  }

  private idMapResult(): ResultTable {
    const m = this.art!.model;
    return {
      title: 'ID map (SruDbIdMapTable)',
      subtitle: 'IdType 0 program, 1 service, 2 app package, 3 user SID',
      notes: ['Dates inside program names (for example "!!svchost.exe!2045/05/31:04:32:22!…") are part of the stored text and are not interpreted.'],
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
      })),
    };
  }

  private deletedResult(): ResultTable {
    const m = this.art!.model;
    const rows: Row[] = [];
    for (const t of m.tables) {
      for (const r of t.deletedRows) {
        const c = t.cells(r);
        rows.push({ key: r.key, cells: { table: t.name, auto: c.AutoIncId ?? '', ts: c.TimeStamp ?? '', app: c['@app'] ?? '', user: c['@user'] ?? '', size: String(r.rec.data.length) }, tone: 'deleted' });
      }
    }
    return {
      title: 'Deleted records',
      subtitle: 'Records flagged deleted in the database pages but not yet overwritten',
      notes: ['Shown as found. A deleted record can be incomplete.'],
      columns: [
        { key: 'table', label: 'Table' },
        { key: 'auto', label: 'AutoIncId' },
        { key: 'ts', label: 'TimeStamp (UTC)', mono: true },
        { key: 'app', label: 'App' },
        { key: 'user', label: 'User' },
        { key: 'size', label: 'Record size (bytes)' },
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
      pairs.push([s.role, s.file.path]);
      pairs.push(['  Size', `${fmtInt(s.file.size)} bytes`]);
      pairs.push(['  SHA-256', s.sha256AtLoad]);
      if (s.unchanged === false) pairs.push(['  WARNING', `The file changed while it was being read. SHA-256 after parsing: ${s.sha256AtCheck}`]);
    }
    pairs.push(['ESE format', `0x${hd.formatVersion.toString(16).toUpperCase()}, revision ${hd.formatRevision}`]);
    pairs.push(['Page size', `${hd.pageSize} bytes`]);
    pairs.push(['Database state', hd.stateName]);
    pairs.push(['Tables', String(m.tables.length)]);
    pairs.push(['Records', fmtInt(m.tables.reduce((n, t) => n + t.rows.length, 0))]);
    pairs.push(['Deleted records found', fmtInt(m.tables.reduce((n, t) => n + t.deletedRows.length, 0))]);
    pairs.push(['Earliest TimeStamp (UTC)', Number.isFinite(lo) ? oleToString(lo) : '']);
    pairs.push(['Latest TimeStamp (UTC)', Number.isFinite(hi) ? oleToString(hi) : '']);
    const p = m.pairing;
    pairs.push(['SOFTWARE pairing', p ? `${p.fileName}: ${p.matchedSids} of ${m.sidsSeen().size} SRUM user SIDs found in ProfileList` : 'Not loaded (optional). Open the SOFTWARE hive from the same computer to add user names.']);
    const notes: string[] = [];
    if (hd.state !== 3) notes.push('The database was not shut down cleanly. Recent records may still be in the ESE log files (SRUxxxxx.log), which ForensicChef does not apply yet.');
    if (m.db.warnings.length) notes.push(`Reader notes: ${m.db.warnings.slice(0, 5).join('; ')}${m.db.warnings.length > 5 ? ` (+${m.db.warnings.length - 5} more)` : ''}`);
    return {
      title: 'Database information',
      subtitle: art.subtitle,
      notes,
      columns: [{ key: 'property', label: 'Property' }, { key: 'value', label: 'Value', mono: true }],
      rows: pairs.map(([k, v], i) => ({ key: `info:${i}`, cells: { property: k, value: v } })),
    };
  }

  // ---------- welcome and status ----------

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
        h('li', {}, 'Times are shown as stored and never converted.')));
  }

  private renderStatus() {
    clear(this.statusBar);
    const offline = networkBlocked();
    if (!offline) this.statusBar.append(h('span', { class: 'warn' }, '● Network policy missing'));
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

export function fmtBytes(n: number): string {
  if (!n) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
}

function fmtCycles(n: number): string {
  const u: [number, string][] = [[1e12, 'T'], [1e9, 'G'], [1e6, 'M'], [1e3, 'K']];
  for (const [d, s] of u) if (n >= d) return `${(n / d).toFixed(n / d >= 100 ? 0 : 1)} ${s}`;
  return String(Math.round(n));
}

function fmtSeconds(s: number): string {
  const hh = Math.floor(s / 3600);
  const mm = Math.floor((s % 3600) / 60);
  return hh ? `${fmtInt(hh)} h ${mm} m` : mm ? `${mm} m ${s % 60} s` : `${s} s`;
}

// Keep the KNOWN_TABLES import used for documentation of the category order.
void KNOWN_TABLES;

/** Bar fill set through CSSOM (inline style attributes are blocked by the page's CSP). */
function barFill(pct: number): HTMLElement {
  const i = document.createElement('i');
  i.style.width = `${Math.max(1, pct).toFixed(1)}%`;
  return i;
}
