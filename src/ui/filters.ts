/**
 * Row search shared by every table view: one free-text box plus any number
 * of column filters ("File name contains temp.exe" and "Extension is .exe").
 * A row must match the text and every column filter. Matching ignores
 * upper and lower case. Nothing runs while typing: Enter (or Search) applies.
 */
import { h, clear, icon } from './dom';

export type MatchOp = 'contains' | 'is' | 'starts' | 'ends' | 'not';

export const MATCH_OPS: [MatchOp, string][] = [
  ['contains', 'contains'],
  ['is', 'is'],
  ['starts', 'starts with'],
  ['ends', 'ends with'],
  ['not', 'does not contain'],
];

export interface ColFilter { col: string; op: MatchOp; value: string }
export interface Filters { text: string; cols: ColFilter[] }

export const noFilters = (): Filters => ({ text: '', cols: [] });

/** True when the text box or any column filter has a value. */
export function hasFilters(f: Filters): boolean {
  return !!f.text.trim() || f.cols.some((c) => c.value.trim() !== '');
}

/** Stable text for caching filtered views. */
export function filtersKey(f: Filters): string {
  return JSON.stringify([f.text.trim().toLowerCase(), f.cols.filter((c) => c.value.trim()).map((c) => [c.col, c.op, c.value.trim().toLowerCase()])]);
}

/** `needle` must already be lower case (compileFilters does that once). */
export function matchValue(value: string, op: MatchOp, needle: string): boolean {
  const v = value.toLowerCase();
  switch (op) {
    case 'is': return v === needle;
    case 'starts': return v.startsWith(needle);
    case 'ends': return v.endsWith(needle);
    case 'not': return !v.includes(needle);
    default: return v.includes(needle);
  }
}

/**
 * Build a row test, or null when nothing is filtered. `get` returns one
 * cell's text; `all` returns the text the free-text box searches.
 */
export function compileFilters(f: Filters): ((get: (col: string) => string, all: () => string) => boolean) | null {
  const text = f.text.trim().toLowerCase();
  const cols = f.cols.map((c) => ({ col: c.col, op: c.op, needle: c.value.trim().toLowerCase() })).filter((c) => c.needle !== '');
  if (!text && !cols.length) return null;
  return (get, all) => {
    for (const c of cols) if (!matchValue(get(c.col), c.op, c.needle)) return false;
    return !text || all().toLowerCase().includes(text);
  };
}

export interface FilterColumn { key: string; label: string }

/**
 * The search bar: a text box, "Add column filter", and one row per column
 * filter. `onApply` gets the new filters when the analyst presses Enter,
 * clicks Search, removes a filter or clears everything.
 */
export function filterBar(opts: {
  columns: FilterColumn[];
  filters: Filters;
  placeholder?: string;
  onApply: (f: Filters) => void;
  /** Extra controls placed after the buttons (date range, app picker, count). */
  extra?: (Node | null)[];
}): HTMLElement {
  const columns = opts.columns.filter((c) => c.key && !c.key.startsWith('@'));
  const label = (k: string) => columns.find((c) => c.key === k)?.label ?? k;
  const text = h('input', { type: 'search', class: 'filter', placeholder: opts.placeholder ?? 'Search all columns. Enter', 'aria-label': 'Search all columns', value: opts.filters.text });
  const rowsBox = h('div', { class: 'frows' });
  const apply = () => opts.onApply(read());

  const read = (): Filters => ({
    text: text.value,
    cols: [...rowsBox.querySelectorAll<HTMLElement>('.frow')].map((r) => ({
      col: (r.querySelector('select.fcol') as HTMLSelectElement).value,
      op: (r.querySelector('select.fop') as HTMLSelectElement).value as MatchOp,
      value: (r.querySelector('input.fval') as HTMLInputElement).value,
    })),
  });

  const onEnter = (el: HTMLElement) => el.addEventListener('keydown', (e) => {
    if ((e as KeyboardEvent).key === 'Enter') { e.preventDefault(); apply(); }
  });
  onEnter(text);
  // The clear (x) button of a search box empties it: show every row again.
  text.addEventListener('search', () => { if (text.value === '') apply(); });

  const addRow = (c: ColFilter, focus: boolean) => {
    const colSel = h('select', { class: 'sel fcol', 'aria-label': 'Column' }, columns.map((x) => h('option', { value: x.key, selected: x.key === c.col }, x.label)));
    const opSel = h('select', { class: 'sel fop', 'aria-label': 'Match' }, MATCH_OPS.map(([v, l]) => h('option', { value: v, selected: v === c.op }, l)));
    const val = h('input', { type: 'text', class: 'filter fval', 'aria-label': `Value for ${label(c.col)}`, placeholder: 'value, press Enter', value: c.value });
    colSel.addEventListener('change', () => val.setAttribute('aria-label', `Value for ${label(colSel.value)}`));
    onEnter(val);
    const row = h('div', { class: 'frow' },
      h('span', { class: 'muted small fjoin' }, rowsBox.children.length ? 'and' : 'Where'),
      colSel, opSel, val,
      h('button', { type: 'button', class: 'btn small ghost', 'aria-label': 'Remove this filter', onclick: () => {
        const had = val.value.trim() !== '';
        row.remove();
        relabel();
        if (had) apply();
      } }, '✕'));
    rowsBox.append(row);
    if (focus) queueMicrotask(() => val.focus());
  };
  const relabel = () => [...rowsBox.querySelectorAll('.fjoin')].forEach((s, i) => { s.textContent = i ? 'and' : 'Where'; });

  for (const c of opts.filters.cols) addRow(c, false);

  const any = hasFilters(opts.filters) || opts.filters.cols.length > 0;
  const bar = h('div', { class: 'fbar' },
    h('div', { class: 'tools wrap-tools' },
      text,
      h('button', { type: 'button', class: 'btn small', onclick: () => addRow({ col: columns[0]?.key ?? '', op: 'contains', value: '' }, true) }, '+ Add column filter'),
      h('button', { type: 'button', class: 'btn small primary', onclick: apply }, icon('search', 14), 'Search'),
      any ? h('button', { type: 'button', class: 'btn small ghost', onclick: () => { text.value = ''; clear(rowsBox); opts.onApply(noFilters()); } }, 'Clear all') : null,
      ...(opts.extra ?? [])),
    rowsBox);
  return bar;
}
