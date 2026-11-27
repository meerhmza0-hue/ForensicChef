import type { ResultTable } from '../src/core/plugin';

function csvCell(v: string): string {
  return /[",\r\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
}

/** CSV of a bookmark table, values exactly as parsed (used by the offline check tool only). */
export function tableToCsv(t: ResultTable): string {
  const lines = [t.columns.map((c) => csvCell(c.label)).join(',')];
  for (const r of t.rows) lines.push(t.columns.map((c) => csvCell(r.cells[c.key] ?? '')).join(','));
  return '﻿' + lines.join('\r\n') + '\r\n';
}
