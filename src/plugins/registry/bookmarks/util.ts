import type { Bookmark, Column, ResultTable, Row, TimeZoneTag } from '../../../core/plugin';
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

/**
 * Time zone of a date written as text (e.g. task XML "2021-03-01T10:00:00Z").
 * Read only from the text: Z is UTC, +hh:mm / -hh:mm is an offset, neither is
 * no time zone. Nothing is converted.
 */
export function textDateTz(s: string): TimeZoneTag | undefined {
  const t = s.trim();
  if (!t) return undefined;
  if (/T\d{2}:\d{2}(:\d{2}(\.\d+)?)?Z$/i.test(t)) return 'utc';
  if (/T\d{2}:\d{2}(:\d{2}(\.\d+)?)?[+-]\d{2}:\d{2}$/.test(t)) return 'offset';
  return 'none';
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

/** Column shorthand. */
export function col(key: string, label: string, mono = false) {
  return mono ? { key, label, mono } : { key, label };
}

/** FILETIME held in an 8-byte value (REG_QWORD or REG_BINARY). */
export function qwordTime(k: RegKey | undefined, name: string): string {
  return filetimeValue(k?.value(name));
}

/** FILETIME split over two DWORD values (e.g. LocalProfileLoadTimeLow/High). */
export function splitTime(k: RegKey | undefined, low: string, high: string): string {
  const lo = num(k, low);
  const hi = num(k, high);
  if (lo === undefined || hi === undefined) return '';
  return filetimeToString((BigInt(hi >>> 0) << 32n) | BigInt(lo >>> 0));
}

/** A 16-byte SYSTEMTIME as "YYYY-MM-DD HH:MM:SS.mmm" (time zone is whatever the writer used). */
export function systemTime(d: Uint8Array, o = 0): string {
  if (d.length < o + 16) return '';
  const v = new DataView(d.buffer, d.byteOffset + o, 16);
  const [y, mo, , day, hh, mi, ss, ms] = [0, 2, 4, 6, 8, 10, 12, 14].map((i) => v.getUint16(i, true));
  if (!y || mo < 1 || mo > 12 || day < 1 || day > 31 || hh > 23 || mi > 59 || ss > 59 || ms > 999) return '';
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${p(y, 4)}-${p(mo)}-${p(day)} ${p(hh)}:${p(mi)}:${p(ss)}.${p(ms, 3)}`;
}

export function u32(d: Uint8Array, o: number): number {
  return d.length >= o + 4 ? new DataView(d.buffer, d.byteOffset + o, 4).getUint32(0, true) : 0;
}

export function u16(d: Uint8Array, o: number): number {
  return d.length >= o + 2 ? new DataView(d.buffer, d.byteOffset + o, 2).getUint16(0, true) : 0;
}

/** Printable UTF-16LE strings of at least `min` characters found in binary data. */
export function utf16Strings(d: Uint8Array, min = 4): string[] {
  const out: string[] = [];
  for (const start of [0, 1]) {
    let cur = '';
    for (let i = start; i + 1 < d.length; i += 2) {
      const c = d[i] | (d[i + 1] << 8);
      if (c >= 0x20 && c < 0xd800 && c !== 0xfffe && c !== 0xffff) cur += String.fromCharCode(c);
      else {
        if (cur.length >= min) out.push(cur);
        cur = '';
      }
    }
    if (cur.length >= min) out.push(cur);
  }
  return out;
}

/** All control sets present (ControlSet001...), current first. */
export function controlSets(h: Hive): string[] {
  const cur = currentControlSet(h);
  const all = h.root().subkeys().map((k) => k.name).filter((n) => /^ControlSet\d{3}$/i.test(n));
  return [cur, ...all.filter((n) => n !== cur)];
}

/** Value names of a key, in MRUList (letters) order, for old-style MRU lists. */
export function mruList(k: RegKey): string[] {
  const s = str(k, 'MRUList');
  return s ? s.split('') : [];
}

export function yesNo(n: number | undefined): string {
  return n === undefined ? '' : n ? 'Yes' : 'No';
}
