/**
 * A table whose cells are worked out when they are shown, so tables with
 * millions of rows ($MFT, $J) do not keep millions of strings in memory.
 */
import type { Column } from '../../core/plugin';

export interface LazyTable {
  id: string;
  name: string;
  description: string;
  notes: string[];
  columns: Column[];
  count: number;
  cell(i: number, key: string): string;
  /** Text searched by the filter box (the most useful columns, not all). */
  searchText(i: number): string;
  /** Placeholder for the search box, naming what the free text covers. */
  searchHint?: string;
  /** Times in the row as stored ("YYYY-MM-DD …"), for the date filter. */
  times?(i: number): string[];
  /** Columns that can be sorted, with a fast key. */
  sortKey?(i: number, key: string): number | string | bigint | undefined;
}

/** A small table built from plain rows. */
export class PlainTable implements LazyTable {
  constructor(
    readonly id: string,
    readonly name: string,
    readonly description: string,
    readonly columns: Column[],
    readonly rows: Record<string, string>[],
    readonly notes: string[] = [],
    timeKeys: string[] = [],
  ) {
    // Tables that store no times get no date filter.
    this.times = timeKeys.length ? (i: number) => timeKeys.map((k) => this.rows[i][k] ?? '').filter(Boolean) : undefined;
  }
  readonly times?: (i: number) => string[];
  get count() { return this.rows.length; }
  cell(i: number, key: string) { return this.rows[i][key] ?? ''; }
  searchText(i: number) { return Object.values(this.rows[i]).join('\u0001'); }
}

/** A growable typed array. */
export class Grow<T extends Uint8Array | Uint16Array | Uint32Array | Int32Array | Float64Array | BigUint64Array> {
  arr: T;
  length = 0;
  constructor(private make: (n: number) => T, cap = 1024) {
    this.arr = make(cap);
  }
  push(v: T extends BigUint64Array ? bigint : number) {
    if (this.length === this.arr.length) {
      const n = this.make(this.arr.length * 2);
      (n as unknown as { set(a: T): void }).set(this.arr);
      this.arr = n;
    }
    (this.arr as unknown as (number | bigint)[])[this.length++] = v as number | bigint;
  }
  get(i: number): T extends BigUint64Array ? bigint : number {
    return (this.arr as unknown as (number | bigint)[])[i] as T extends BigUint64Array ? bigint : number;
  }
}
