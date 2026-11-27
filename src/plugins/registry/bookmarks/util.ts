import type { Bookmark, Column, ResultTable, Row } from '../../../core/plugin';
import { filetimeFromBytes, filetimeToString } from '../../../core/time';
import type { Hive, RegKey, RegValue } from '../hive';
import { decodeValue, regMultiString, regString } from '../values';

export interface BookmarkCtx {
  hive: Hive;
  artifactId: string;
  nodeId(key: RegKey): string;
}

export type BookmarkDef = Omit<Bookmark, 'run'> & { run(ctx: BookmarkCtx): ResultTable };

export function str(k: RegKey | undefined, name: string): string {
  const v = k?.value(name);
  if (!v) return '';
  if (v.type === 7) return regMultiString(v.data()).join(', ');
  if (v.type === 1 || v.type === 2) return regString(v.data());
  return decodeValue(v.type, v.data()).display;
}

export function num(k: RegKey | undefined, name: string): number | undefined {
  const v = k?.value(name);
  if (!v) return undefined;
  const d = v.data();
  if (d.length >= 4 && (v.type === 4 || v.type === 3 || v.type === 0 || d.length === 4)) {
    return new DataView(d.buffer, d.byteOffset, 4).getUint32(0, true);
  }
  if (v.type === 1) {
    const n = parseInt(regString(d), 10);
    return isNaN(n) ? undefined : n;
  }
  return undefined;
}

export function filetimeValue(v: RegValue | undefined): string {
  if (!v) return '';
  const d = v.data();
  return d.length >= 8 ? filetimeToString(filetimeFromBytes(d)) : '';
}

export function lastWrite(k: RegKey | undefined): string {
  return k ? filetimeToString(k.lastWritten) : '';
}

/** "ControlSet001" etc., from Select\Current. */
export function currentControlSet(h: Hive): string {
  const sel = h.get('Select');
  const n = num(sel, 'Current') ?? num(sel, 'Default') ?? 1;
  const name = `ControlSet${String(n).padStart(3, '0')}`;
  return h.get(name) ? name : 'ControlSet001';
}

export function row(ctx: BookmarkCtx, key: RegKey, rowKey: string, cells: Record<string, string>, valueName?: string): Row {
  const r: Row = {
    key: rowKey,
    cells,
    goto: { artifactId: ctx.artifactId, nodeId: ctx.nodeId(key), rowKey: valueName },
  };
  if (valueName !== undefined) {
    const v = key.value(valueName);
    if (v) r.bytes = v.data();
  }
  return r;
}

export function table(title: string, columns: Column[], rows: Row[], notes: string[] = [], subtitle?: string): ResultTable {
  return { title, columns, rows, notes, subtitle };
}

export function notFound(title: string, path: string): ResultTable {
  return { title, columns: [{ key: 'msg', label: 'Result' }], rows: [], notes: [`Key not found in this hive: ${path}`] };
}

/** Value names in MRUListEx order (array of DWORD indexes ending 0xFFFFFFFF). */
export function mruListEx(k: RegKey): number[] {
  const v = k.value('MRUListEx');
  if (!v) return [];
  const d = v.data();
  const view = new DataView(d.buffer, d.byteOffset, d.byteLength);
  const out: number[] = [];
  for (let i = 0; i + 4 <= d.length; i += 4) {
    const n = view.getUint32(i, true);
    if (n === 0xffffffff) break;
    out.push(n);
  }
  return out;
}

export function propertyTable(ctx: BookmarkCtx, title: string, key: RegKey, names: [string, string][], notes: string[] = []): ResultTable {
  const rows: Row[] = [];
  for (const [valueName, label] of names) {
    const v = key.value(valueName);
    if (!v) continue;
    rows.push(row(ctx, key, valueName, { property: label, value: decodeValue(v.type, v.data()).full.split('\n').join(', ') }, valueName));
  }
  return table(
    title,
    [
      { key: 'property', label: 'Property' },
      { key: 'value', label: 'Value', mono: true },
    ],
    rows,
    notes,
    `${key.path} · last write ${lastWrite(key)}`,
  );
}
