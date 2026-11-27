import type { OpenedArtifact, ResultTable } from '../core/plugin';

/** Exports contain parsed results only. Evidence files are never re-exported. */

function csvCell(s: string, excelSafe: boolean): string {
  // Excel-safe mode guards against spreadsheet formula injection from evidence
  // content by prefixing an apostrophe. The default keeps values exactly as parsed.
  const v = excelSafe && /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  return /[",\r\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
}

/** CSV of a table. Values are exact unless `excelSafe` is set. */
export function tableToCsv(t: ResultTable, excelSafe = false): string {
  const lines = [t.columns.map((c) => csvCell(c.label, excelSafe)).join(',')];
  for (const r of t.rows) lines.push(t.columns.map((c) => csvCell(r.cells[c.key] ?? '', excelSafe)).join(','));
  return '﻿' + lines.join('\r\n') + '\r\n';
}

export function tableToJson(t: ResultTable, art?: OpenedArtifact): string {
  return JSON.stringify(
    {
      tool: 'ForensicChef',
      exportedAtUtc: new Date().toISOString(),
      source: art
        ? {
            artifact: art.title,
            path: art.subtitle,
            view: art.activeView,
            files: art.sources.map((s) => ({ name: s.file.path, role: s.role, sha256: s.sha256AtLoad, unchanged: s.unchanged })),
          }
        : undefined,
      title: t.title,
      subtitle: t.subtitle,
      notes: t.notes,
      columns: t.columns.map((c) => ({ key: c.key, label: c.label })),
      rows: t.rows.map((r) => r.cells),
    },
    null,
    2,
  );
}

export function download(name: string, text: string, type: string) {
  const blob = new Blob([text], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

export function safeFileName(s: string): string {
  return s.replace(/[^\w.-]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 80) || 'export';
}
