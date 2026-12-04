/**
 * The event log query language: a search part, then optional pipe steps.
 *
 *   channel=Security EventID IN (4624,4625) LogonType=10
 *     | stats count by TargetUserName, IpAddress | sort -count
 *
 * Search part: bare words (any field contains), "exact phrases",
 * field=value (wildcards * and ?), != < <= > >=, field IN (a,b), AND, OR,
 * NOT and brackets; a space between terms means AND. Field names and text
 * ignore upper/lower case. Values are compared as stored: numbers as
 * numbers (decimal or 0x hex), everything else as text.
 *
 * Pipe steps: where, search, table, fields, sort, head, tail, dedup, stats,
 * top, rare, timeline, rex. Nothing here can write, export or fetch.
 *
 * Generic over the item type: the caller supplies how to read a field.
 */

export interface Source<T> {
  /** Value of a field (name already lower case), or undefined when absent. */
  get(item: T, lcName: string): string | undefined;
  /** Every [name, value] of an item, in display order. */
  all(item: T): [string, string][];
  /** Field used by `timeline` (lower case). */
  timeField: string;
}

/** One result row: an event (with extra fields from rex), or a computed row. */
export interface QRow<T> { item?: T; vals?: Map<string, string> }

export interface QResult<T> {
  rows: QRow<T>[];
  /** Columns chosen by the query (display names); null = the default event view. */
  columns: string[] | null;
  /** True when a step (stats/top/rare/timeline) turned events into a table. */
  transformed: boolean;
  /** The timeline step's bucket size, when one ran. */
  timeline?: string;
  /** Events matched by the search part (before the pipe steps). */
  matched: number;
}

export class QueryError extends Error {
  constructor(message: string, readonly pos: number) { super(message); }
}

// ---------------------------------------------------------------- tokens

type Tok =
  | { k: 'word'; v: string; pos: number }
  | { k: 'str'; v: string; pos: number }
  | { k: 'op'; v: string; pos: number }
  | { k: 'pipe' | 'lp' | 'rp' | 'comma'; pos: number };

const OPS = ['!=', '<=', '>=', '=', '<', '>'];

export function tokenize(q: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  while (i < q.length) {
    const ch = q[i];
    if (/\s/.test(ch)) { i++; continue; }
    if (ch === '|') { out.push({ k: 'pipe', pos: i++ }); continue; }
    if (ch === '(') { out.push({ k: 'lp', pos: i++ }); continue; }
    if (ch === ')') { out.push({ k: 'rp', pos: i++ }); continue; }
    if (ch === ',') { out.push({ k: 'comma', pos: i++ }); continue; }
    if (ch === '"') {
      const start = i++;
      let v = '';
      while (i < q.length && q[i] !== '"') {
        // Only \" is an escape, so Windows paths and regexes keep their backslashes.
        if (q[i] === '\\' && q[i + 1] === '"') { v += '"'; i += 2; continue; }
        v += q[i++];
      }
      if (i >= q.length) throw new QueryError('A quote is not closed', start);
      i++;
      out.push({ k: 'str', v, pos: start });
      continue;
    }
    if (ch === "'") {
      // Single quotes: taken literally, no escapes (handy for paths ending in \).
      const start = i;
      const end = q.indexOf("'", i + 1);
      if (end < 0) throw new QueryError('A quote is not closed', start);
      out.push({ k: 'str', v: q.slice(i + 1, end), pos: start });
      i = end + 1;
      continue;
    }
    const op = OPS.find((o) => q.startsWith(o, i));
    if (op) { out.push({ k: 'op', v: op, pos: i }); i += op.length; continue; }
    const start = i;
    while (i < q.length && !/[\s|(),"=<>]/.test(q[i]) && !q.startsWith('!=', i)) i++;
    out.push({ k: 'word', v: q.slice(start, i), pos: start });
  }
  return out;
}

// ---------------------------------------------------------------- expressions

export type Expr =
  | { k: 'and' | 'or'; a: Expr; b: Expr }
  | { k: 'not'; a: Expr }
  | { k: 'all' }
  | { k: 'term'; v: string }
  | { k: 'cmp'; field: string; op: string; v: string }
  | { k: 'in'; field: string; vs: string[] };

class Parser {
  i = 0;
  constructor(private t: Tok[], private end: number) {}
  peek(): Tok | undefined { return this.i < this.end ? this.t[this.i] : undefined; }
  next(): Tok | undefined { return this.i < this.end ? this.t[this.i++] : undefined; }
  at(): number { return this.peek()?.pos ?? (this.t[this.end - 1]?.pos ?? 0); }
  isKw(w: string): boolean {
    const p = this.peek();
    return !!p && p.k === 'word' && p.v.toUpperCase() === w;
  }
  expr(): Expr {
    let a = this.and();
    while (this.isKw('OR')) { this.next(); a = { k: 'or', a, b: this.and() }; }
    return a;
  }
  and(): Expr {
    let a = this.not();
    for (;;) {
      const p = this.peek();
      if (!p || p.k === 'rp' || this.isKw('OR')) return a;
      if (this.isKw('AND')) this.next();
      a = { k: 'and', a, b: this.not() };
    }
  }
  not(): Expr {
    if (this.isKw('NOT')) { this.next(); return { k: 'not', a: this.not() }; }
    return this.primary();
  }
  value(): string {
    const v = this.next();
    if (!v || (v.k !== 'word' && v.k !== 'str')) throw new QueryError('A value is missing here', this.at());
    return v.v;
  }
  primary(): Expr {
    const p = this.next();
    if (!p) throw new QueryError('The search ends too early', this.at());
    if (p.k === 'lp') {
      const e = this.expr();
      const r = this.next();
      if (!r || r.k !== 'rp') throw new QueryError('A bracket is not closed', p.pos);
      return e;
    }
    if (p.k === 'str') return { k: 'term', v: p.v };
    if (p.k !== 'word') throw new QueryError(`Unexpected "${p.k === 'op' ? p.v : p.k === 'comma' ? ',' : ')'}"`, p.pos);
    const n = this.peek();
    if (n && n.k === 'op') {
      this.next();
      return { k: 'cmp', field: p.v.toLowerCase(), op: n.v, v: this.value() };
    }
    if (n && n.k === 'word' && n.v.toUpperCase() === 'IN') {
      this.next();
      const lp = this.next();
      if (!lp || lp.k !== 'lp') throw new QueryError('IN needs a list in brackets: IN (a, b)', this.at());
      const vs: string[] = [];
      for (;;) {
        vs.push(this.value());
        const s = this.next();
        if (s?.k === 'rp') break;
        if (s?.k !== 'comma') throw new QueryError('Separate IN values with commas and close the bracket', s?.pos ?? this.at());
      }
      return { k: 'in', field: p.v.toLowerCase(), vs };
    }
    if (p.v === '*') return { k: 'all' };
    return { k: 'term', v: p.v };
  }
}

const NUM = /^-?(0x[0-9a-f]+|\d+(\.\d+)?)$/i;
function num(s: string): number | null {
  const t = s.trim();
  if (!NUM.test(t)) return null;
  const neg = t.startsWith('-');
  const body = neg ? t.slice(1) : t;
  const n = /^0x/i.test(body) ? parseInt(body, 16) : Number(body);
  return neg ? -n : n;
}

const reCache = new Map<string, RegExp>();
function wildcard(p: string, anchored: boolean): RegExp {
  const key = `${anchored ? 1 : 0}${p}`;
  let r = reCache.get(key);
  if (!r) {
    const body = p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
    r = new RegExp(anchored ? `^${body}$` : body, 'is');
    reCache.set(key, r);
  }
  return r;
}

function equals(value: string, want: string): boolean {
  if (/[*?]/.test(want)) return wildcard(want, true).test(value);
  const a = num(value);
  const b = num(want);
  if (a !== null && b !== null) return a === b;
  return value.toLowerCase() === want.toLowerCase();
}

function compare(a: string, b: string): number {
  const x = num(a);
  const y = num(b);
  if (x !== null && y !== null) return x - y;
  const p = a.toLowerCase();
  const q = b.toLowerCase();
  return p < q ? -1 : p > q ? 1 : 0;
}

/** Field names that match a pattern like Target* (lower case). */
function fieldsLike<T>(src: Source<T>, item: T, pat: string): string[] {
  const re = wildcard(pat, true);
  return src.all(item).map(([k]) => k.toLowerCase()).filter((k) => re.test(k));
}

export function evaluate<T>(e: Expr, src: Source<T>, row: QRow<T>): boolean {
  const get = (f: string) => getVal(src, row, f);
  switch (e.k) {
    case 'all': return true;
    case 'and': return evaluate(e.a, src, row) && evaluate(e.b, src, row);
    case 'or': return evaluate(e.a, src, row) || evaluate(e.b, src, row);
    case 'not': return !evaluate(e.a, src, row);
    case 'term': {
      const re = /[*?]/.test(e.v) ? wildcard(e.v, false) : null;
      const needle = e.v.toLowerCase();
      const vals = row.item ? src.all(row.item).map(([, v]) => v) : [];
      if (row.vals) vals.push(...row.vals.values());
      return vals.some((v) => (re ? re.test(v) : v.toLowerCase().includes(needle)));
    }
    case 'in': {
      const v = get(e.field);
      return v !== undefined && e.vs.some((w) => equals(v, w));
    }
    case 'cmp': {
      const names = /[*?]/.test(e.field) && row.item ? fieldsLike(src, row.item, e.field) : [e.field];
      const test = (v: string | undefined) => {
        if (e.op === '!=') return v === undefined || !equals(v, e.v);
        if (v === undefined) return false;
        if (e.op === '=') return equals(v, e.v);
        const c = compare(v, e.v);
        return e.op === '<' ? c < 0 : e.op === '<=' ? c <= 0 : e.op === '>' ? c > 0 : c >= 0;
      };
      return e.op === '!=' ? names.every((n) => test(get(n))) : names.some((n) => test(get(n)));
    }
  }
}

function getVal<T>(src: Source<T>, row: QRow<T>, lc: string): string | undefined {
  const v = row.vals?.get(lc);
  if (v !== undefined) return v;
  return row.item !== undefined ? src.get(row.item, lc) : undefined;
}

// ---------------------------------------------------------------- pipeline

const listArgs = (toks: Tok[]) => toks.filter((t) => t.k === 'word' || t.k === 'str').map((t) => (t as { v: string }).v);

/** Split tokens on top-level pipes. */
function segments(toks: Tok[]): Tok[][] {
  const out: Tok[][] = [[]];
  for (const t of toks) {
    if (t.k === 'pipe') out.push([]);
    else out[out.length - 1].push(t);
  }
  return out;
}

export interface ParsedQuery { search: Expr; steps: { name: string; toks: Tok[]; pos: number }[] }

const STEPS = new Set(['where', 'search', 'table', 'fields', 'sort', 'head', 'tail', 'dedup', 'stats', 'top', 'rare', 'timeline', 'rex']);

export function parseQuery(q: string): ParsedQuery {
  const toks = tokenize(q);
  const segs = segments(toks);
  const first = segs[0];
  let search: Expr = { k: 'all' };
  if (first.length) {
    const p = new Parser(first, first.length);
    search = p.expr();
    if (p.peek()) throw new QueryError('Unexpected text', p.at());
  }
  const steps = segs.slice(1).map((s, i) => {
    const head = s[0];
    if (!head || head.k !== 'word') throw new QueryError(`Pipe step ${i + 1} is empty`, head?.pos ?? q.length);
    const name = head.v.toLowerCase();
    if (!STEPS.has(name)) throw new QueryError(`Unknown step "${head.v}". Steps: ${[...STEPS].join(', ')}`, head.pos);
    return { name, toks: s.slice(1), pos: head.pos };
  });
  // Validate expressions and arguments now so errors show before anything runs.
  for (const st of steps) {
    if (st.name === 'where' || st.name === 'search') {
      const p = new Parser(st.toks, st.toks.length);
      p.expr();
      if (p.peek()) throw new QueryError('Unexpected text', p.at());
    }
    if (st.name === 'stats') parseStats(st.toks, st.pos);
    if (st.name === 'timeline') spanMinutes(st.toks, st.pos);
    if (st.name === 'rex') parseRex(st.toks, st.pos);
  }
  return { search, steps };
}

interface Agg { fn: string; field?: string; as: string }

function parseStats(toks: Tok[], pos: number): { aggs: Agg[]; by: string[] } {
  const aggs: Agg[] = [];
  let i = 0;
  const FN = ['count', 'dc', 'min', 'max', 'values', 'first', 'last', 'sum', 'avg'];
  while (i < toks.length) {
    const t = toks[i];
    if (t.k === 'comma') { i++; continue; }
    if (t.k !== 'word') throw new QueryError('Expected a function like count or dc(Field)', t.pos);
    if (t.v.toLowerCase() === 'by') break;
    const fn = t.v.toLowerCase();
    if (!FN.includes(fn)) throw new QueryError(`Unknown stats function "${t.v}". Use: ${FN.join(', ')}`, t.pos);
    i++;
    let field: string | undefined;
    if (toks[i]?.k === 'lp') {
      const f = toks[i + 1];
      if (!f || (f.k !== 'word' && f.k !== 'str') || toks[i + 2]?.k !== 'rp') throw new QueryError(`Write ${fn}(FieldName)`, t.pos);
      field = f.v;
      i += 3;
    } else if (fn !== 'count') throw new QueryError(`${fn} needs a field: ${fn}(FieldName)`, t.pos);
    let as = field ? `${fn}(${field})` : 'count';
    const a = toks[i];
    if (a?.k === 'word' && a.v.toLowerCase() === 'as') {
      const n = toks[i + 1];
      if (!n || (n.k !== 'word' && n.k !== 'str')) throw new QueryError('"as" needs a name', a.pos);
      as = n.v;
      i += 2;
    }
    aggs.push({ fn, field, as });
  }
  if (!aggs.length) throw new QueryError('stats needs at least one function, e.g. stats count by EventID', pos);
  const by = i < toks.length ? listArgs(toks.slice(i + 1)) : [];
  return { aggs, by };
}

const SPAN_UNITS: Record<string, number> = { m: 1, min: 1, h: 60, hour: 60, d: 1440, day: 1440 };

function spanMinutes(toks: Tok[], pos: number): { minutes: number; label: string } {
  if (!toks.length) return { minutes: 60, label: '1h' };
  const raw = toks.map((t) => (t.k === 'op' || t.k === 'word' || t.k === 'str' ? t.v : '')).join('');
  const m = /^(?:span=)?(\d+)([a-z]+)$/i.exec(raw);
  const unit = m ? SPAN_UNITS[m[2].toLowerCase()] : undefined;
  if (!m || !unit || !Number(m[1])) throw new QueryError('Write timeline span=1h (units: m, h, d)', pos);
  return { minutes: Number(m[1]) * unit, label: `${Number(m[1])}${m[2].toLowerCase()}` };
}

function parseRex(toks: Tok[], pos: number): { field: string; re: RegExp } {
  let field = '';
  let pattern: string | undefined;
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    if (t.k === 'word' && t.v.toLowerCase() === 'field' && toks[i + 1]?.k === 'op') {
      const v = toks[i + 2];
      if (v && (v.k === 'word' || v.k === 'str')) field = v.v;
      i += 2;
    } else if (t.k === 'str') pattern = t.v;
  }
  if (!field || pattern === undefined) throw new QueryError('Write rex field=Name "(?<new>regex)"', pos);
  let re: RegExp;
  try { re = new RegExp(pattern, 'i'); } catch (e) { throw new QueryError(`Regex error: ${(e as Error).message}`, pos); }
  if (!/\(\?<[A-Za-z_][A-Za-z0-9_]*>/.test(pattern)) throw new QueryError('rex needs a named group, e.g. (?<user>\\w+)', pos);
  return { field, re };
}

/**
 * Bucket a stored date text ("YYYY-MM-DD HH:MM:SS…") to a span. The text
 * is read as plain numbers: no time zone is applied.
 */
export function bucket(text: string, minutes: number): string | undefined {
  const m = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})/.exec(text);
  if (!m) return undefined;
  const t = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5]) / 60000; // arithmetic only
  const b = Math.floor(t / minutes) * minutes;
  const d = new Date(b * 60000).toISOString();
  return `${d.slice(0, 10)} ${d.slice(11, 16)}`;
}

export function run<T>(q: string | ParsedQuery, items: T[], src: Source<T>): QResult<T> {
  const pq = typeof q === 'string' ? parseQuery(q) : q;
  let rows: QRow<T>[] = items.filter((it) => evaluate(pq.search, src, { item: it })).map((item) => ({ item }));
  const matched = rows.length;
  let columns: string[] | null = null;
  let transformed = false;
  let timeline: string | undefined;
  const g = (r: QRow<T>, f: string) => getVal(src, r, f.toLowerCase());
  for (const st of pq.steps) {
    const args = listArgs(st.toks);
    switch (st.name) {
      case 'where':
      case 'search': {
        const e = new Parser(st.toks, st.toks.length).expr();
        rows = rows.filter((r) => evaluate(e, src, r));
        break;
      }
      case 'table':
        if (!args.length) throw new QueryError('table needs field names', st.pos);
        columns = args;
        break;
      case 'fields': {
        const minus = st.toks[0]?.k === 'word' && st.toks[0].v === '-';
        const names = minus ? args.slice(1) : args.filter((a) => a !== '+');
        if (minus) {
          const drop = new Set(names.map((n) => n.toLowerCase()));
          const base: string[] = columns ?? (rows[0]?.item ? src.all(rows[0].item).map(([k]) => k) : []);
          columns = base.filter((c: string) => !drop.has(c.toLowerCase()));
        } else columns = names;
        break;
      }
      case 'sort': {
        const keys: { f: string; dir: number }[] = [];
        for (const t of st.toks) {
          if (t.k !== 'word' && t.k !== 'str') continue;
          const v = t.v;
          if (v === '-' || v === '+') { keys.push({ f: '', dir: v === '-' ? -1 : 1 }); continue; }
          const last = keys[keys.length - 1];
          if (last && last.f === '') { last.f = v; continue; }
          keys.push(v.startsWith('-') ? { f: v.slice(1), dir: -1 } : { f: v.replace(/^\+/, ''), dir: 1 });
        }
        if (!keys.length || keys.some((k) => !k.f)) throw new QueryError('sort needs field names (minus for descending): sort -count', st.pos);
        rows = rows.slice().sort((a, b) => {
          for (const k of keys) {
            const x = g(a, k.f);
            const y = g(b, k.f);
            if (x === undefined && y === undefined) continue;
            if (x === undefined) return 1;
            if (y === undefined) return -1;
            const c = compare(x, y);
            if (c) return c * k.dir;
          }
          return 0;
        });
        break;
      }
      case 'head':
      case 'tail': {
        const n = args.length ? Number(args[0]) : 10;
        if (!Number.isInteger(n) || n < 0) throw new QueryError(`${st.name} needs a number`, st.pos);
        rows = st.name === 'head' ? rows.slice(0, n) : rows.slice(Math.max(0, rows.length - n));
        break;
      }
      case 'dedup': {
        if (!args.length) throw new QueryError('dedup needs field names', st.pos);
        const seen = new Set<string>();
        rows = rows.filter((r) => {
          const vals = args.map((f) => g(r, f));
          if (vals.every((v) => v === undefined)) return true;
          const k = JSON.stringify(vals);
          if (seen.has(k)) return false;
          seen.add(k);
          return true;
        });
        break;
      }
      case 'stats': {
        const { aggs, by } = parseStats(st.toks, st.pos);
        const groups = new Map<string, QRow<T>[]>();
        for (const r of rows) {
          const keyVals = by.map((f) => g(r, f));
          if (by.length && keyVals.some((v) => v === undefined)) continue;
          const k = JSON.stringify(keyVals);
          let list = groups.get(k);
          if (!list) groups.set(k, (list = []));
          list.push(r);
        }
        const out: QRow<T>[] = [];
        for (const [k, list] of groups) {
          const vals = new Map<string, string>();
          (JSON.parse(k) as string[]).forEach((v, i) => vals.set(by[i].toLowerCase(), v));
          for (const a of aggs) vals.set(a.as.toLowerCase(), aggregate(a, list, (r) => (a.field ? g(r, a.field) : undefined)));
          out.push({ vals });
        }
        rows = out;
        columns = [...by, ...aggs.map((a) => a.as)];
        transformed = true;
        break;
      }
      case 'top':
      case 'rare': {
        let limit = 10;
        const fields: string[] = [];
        for (let i = 0; i < st.toks.length; i++) {
          const t = st.toks[i];
          if (t.k === 'word' && t.v.toLowerCase() === 'limit' && st.toks[i + 1]?.k === 'op') {
            const v = st.toks[i + 2];
            limit = v && v.k === 'word' ? Number(v.v) : NaN;
            i += 2;
          } else if (t.k === 'word' && /^\d+$/.test(t.v) && !fields.length) limit = Number(t.v);
          else if (t.k === 'word' || t.k === 'str') fields.push(t.v);
        }
        if (!fields.length || !Number.isInteger(limit) || limit < 1) throw new QueryError(`Write ${st.name} 10 FieldName`, st.pos);
        const counts = new Map<string, number>();
        let total = 0;
        for (const r of rows) {
          const vals = fields.map((f) => g(r, f));
          if (vals.some((v) => v === undefined)) continue;
          const k = JSON.stringify(vals);
          counts.set(k, (counts.get(k) ?? 0) + 1);
          total++;
        }
        const sorted = [...counts.entries()].sort((a, b) => (st.name === 'top' ? b[1] - a[1] : a[1] - b[1]));
        rows = sorted.slice(0, limit).map(([k, n]) => {
          const vals = new Map<string, string>();
          (JSON.parse(k) as string[]).forEach((v, i) => vals.set(fields[i].toLowerCase(), v));
          vals.set('count', String(n));
          vals.set('percent', total ? ((n * 100) / total).toFixed(2) : '0');
          return { vals };
        });
        columns = [...fields, 'count', 'percent'];
        transformed = true;
        break;
      }
      case 'timeline': {
        const { minutes, label } = spanMinutes(st.toks, st.pos);
        const counts = new Map<string, number>();
        for (const r of rows) {
          const v = g(r, src.timeField);
          const b = v ? bucket(v, minutes) : undefined;
          if (b) counts.set(b, (counts.get(b) ?? 0) + 1);
        }
        rows = [...counts.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([k, n]) => ({ vals: new Map([['time', k], ['count', String(n)]]) }));
        columns = ['time', 'count'];
        transformed = true;
        timeline = label;
        break;
      }
      case 'rex': {
        const { field, re } = parseRex(st.toks, st.pos);
        const names = [...re.source.matchAll(/\(\?<([A-Za-z_][A-Za-z0-9_]*)>/g)].map((m) => m[1]);
        rows = rows.map((r) => {
          const v = g(r, field);
          const m = v !== undefined ? re.exec(v) : null;
          if (!m?.groups) return r;
          const vals = new Map(r.vals ?? []);
          for (const n of names) if (m.groups[n] !== undefined) vals.set(n.toLowerCase(), m.groups[n]);
          return { item: r.item, vals };
        });
        if (columns) columns = [...columns, ...names.filter((n) => !columns!.some((c) => c.toLowerCase() === n.toLowerCase()))];
        break;
      }
    }
  }
  return { rows, columns, transformed, timeline, matched };
}

function aggregate<T>(a: Agg, list: QRow<T>[], get: (r: QRow<T>) => string | undefined): string {
  if (a.fn === 'count' && !a.field) return String(list.length);
  const vals = list.map(get).filter((v): v is string => v !== undefined);
  switch (a.fn) {
    case 'count': return String(vals.length);
    case 'dc': return String(new Set(vals.map((v) => v.toLowerCase())).size);
    case 'min': return vals.length ? vals.reduce((m, v) => (compare(v, m) < 0 ? v : m)) : '';
    case 'max': return vals.length ? vals.reduce((m, v) => (compare(v, m) > 0 ? v : m)) : '';
    case 'values': return [...new Set(vals)].sort((x, y) => compare(x, y)).join(', ');
    case 'first': return vals[0] ?? '';
    case 'last': return vals[vals.length - 1] ?? '';
    case 'sum':
    case 'avg': {
      const nums = vals.map(num).filter((n): n is number => n !== null);
      if (!nums.length) return '';
      const s = nums.reduce((x, y) => x + y, 0);
      return String(a.fn === 'sum' ? s : +(s / nums.length).toFixed(4));
    }
  }
  return '';
}
