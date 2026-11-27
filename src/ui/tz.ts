import type { Column, ResultTable, TimeZoneTag } from '../core/plugin';
import { h } from './dom';

/**
 * Time zone tags. ForensicChef never converts a time: each one is shown as
 * it was stored. These tags only say which clock it was stored in.
 */
const TZ_RE = /\s*\((utc|local|no time zone)(?:,\s*([^)]*))?\)\s*$/i;

export const TZ_TEXT: Record<TimeZoneTag, { tag: string; title: string; legend: string }> = {
  utc: {
    tag: 'UTC',
    title: 'Stored by Windows as UTC. Shown unchanged.',
    legend: 'UTC: stored by Windows as UTC and shown unchanged.',
  },
  local: {
    tag: 'LOCAL',
    title: "NOT UTC. The computer's own local clock when it was written. Shown unchanged.",
    legend: "LOCAL: NOT UTC. The computer's local clock when it was written. Check the Time zone bookmark in SYSTEM before comparing with UTC times.",
  },
  none: {
    tag: 'NO TZ',
    title: 'Date text written by a program, with no time zone. Shown unchanged.',
    legend: 'NO TZ: date text written by an installer or program. It carries no time zone, so it cannot be placed exactly on a UTC timeline.',
  },
};

/** Split "Last run (UTC)" into its text and tag. */
export function splitTz(label: string, tz?: TimeZoneTag): { text: string; tz?: TimeZoneTag } {
  const m = TZ_RE.exec(label);
  if (!m) return { text: label, tz };
  const kind = m[1].toLowerCase();
  const found: TimeZoneTag = kind === 'utc' ? 'utc' : kind === 'local' ? 'local' : 'none';
  const rest = label.slice(0, m.index) + (m[2] ? ` (${m[2]})` : '');
  return { text: rest, tz: tz ?? found };
}

export function tzChip(tz: TimeZoneTag): HTMLElement {
  const t = TZ_TEXT[tz];
  return h('span', { class: `tz tz-${tz}`, title: t.title }, t.tag);
}

/** A label with its time zone tag, if it has one. */
export function tzLabel(label: string, tz?: TimeZoneTag): (string | HTMLElement)[] {
  const s = splitTz(label, tz);
  return s.tz ? [s.text, tzChip(s.tz)] : [s.text];
}

/** Our own property names in key/value tables (never evidence text). */
export const PROPERTY_COLUMN = 'property';

/** True when at least one row has something in this column. */
export function hasValues(t: ResultTable, key: string): boolean {
  return t.rows.some((r) => (r.cells[key] ?? '') !== '');
}

/** Which time zones appear in a table (columns with no values are left out). */
export function tablesZones(t: ResultTable): Set<TimeZoneTag> {
  const out = new Set<TimeZoneTag>();
  for (const c of t.columns) {
    const z = splitTz(c.label, c.tz).tz;
    if (z && hasValues(t, c.key)) out.add(z);
  }
  if (t.columns.some((c: Column) => c.key === PROPERTY_COLUMN)) {
    for (const r of t.rows) {
      const z = splitTz(r.cells[PROPERTY_COLUMN] || '').tz;
      if (z && Object.entries(r.cells).some(([k, v]) => k !== PROPERTY_COLUMN && v)) out.add(z);
    }
  }
  return out;
}

/** The notice shown above a table that has times in it. */
export function tzBanner(zones: Set<TimeZoneTag>, rawValues: boolean): HTMLElement | null {
  if (!zones.size && !rawValues) return null;
  const warn = zones.has('local') || zones.has('none');
  const items: HTMLElement[] = [];
  for (const z of ['utc', 'local', 'none'] as TimeZoneTag[]) {
    if (zones.has(z)) items.push(h('li', {}, tzChip(z), ' ', TZ_TEXT[z].legend.replace(/^[^:]+:\s*/, '')));
  }
  if (rawValues) {
    items.push(h('li', {}, h('span', { class: 'tz tz-raw' }, 'DATA'), ' ', 'Value data is shown exactly as stored. Dates inside strings or binary data are not interpreted, so their time zone is not known.'));
  }
  return h('div', { class: `tzbar${warn ? ' warn' : ''}`, role: 'note', 'aria-label': 'Time zones in this view' },
    h('strong', {}, warn ? 'Not every time in this view is UTC. Times are shown as stored and never converted.' : 'Times are shown as stored and never converted.'),
    h('ul', {}, items));
}
