/**
 * Binary XML decoder for EVTX event records (written fresh from the
 * libyal "Windows XML Event Log (EVTX)" format notes).
 *
 * Every name and template offset in binary XML is relative to the start of
 * the 64 KiB chunk that holds the record, so the decoder works on the
 * chunk's bytes. It only reads them. Templates are parsed once per chunk
 * and cached by their offset.
 *
 * Values are shown as Windows renders them in event XML (numbers in
 * decimal, hex types as 0x…, GUIDs in braces, SIDs as S-1-…). FILETIME and
 * SYSTEMTIME values are decoded to dates as stored: no time zone is
 * applied or added (john, 2026-12-04).
 */
import { guidAt, latin1, utf16 } from '../../core/bytes';
import { filetimeToString } from '../../core/time';

export interface XText { t: 'text'; text: string; /** Value type when it came from a substitution. */ vt?: number }
export interface XElement { t: 'el'; name: string; attrs: { name: string; value: string }[]; children: XNode[] }
export interface XOther { t: 'cdata' | 'pi'; text: string }
export type XNode = XElement | XText | XOther;

/** A node of a template definition, before values are filled in. */
type TNode =
  | { t: 'el'; name: string; attrs: { name: string; parts: TPart[] }[]; children: TNode[] }
  | { t: 'text'; text: string }
  | { t: 'cdata' | 'pi'; text: string }
  | { t: 'sub'; id: number; vt: number; optional: boolean };
type TPart = { t: 'text'; text: string } | { t: 'sub'; id: number; vt: number; optional: boolean };

export class BinXmlError extends Error {}

/** Per-chunk decoding context: the chunk bytes and its template cache. */
export class ChunkCtx {
  readonly view: DataView;
  readonly templates = new Map<number, TNode[]>();
  private readonly names = new Map<number, string>();
  constructor(readonly bytes: Uint8Array) {
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }
  need(o: number, n: number) {
    if (o < 0 || n < 0 || o + n > this.bytes.length) throw new BinXmlError(`Read past the end of the chunk at offset ${o}`);
  }
  u8(o: number) { this.need(o, 1); return this.bytes[o]; }
  u16(o: number) { this.need(o, 2); return this.view.getUint16(o, true); }
  u32(o: number) { this.need(o, 4); return this.view.getUint32(o, true); }
  /** Name string at a chunk offset: next offset (4), hash (2), length in characters (2), UTF-16, NUL. */
  name(o: number): { name: string; size: number } {
    const n = this.u16(o + 6);
    this.need(o + 8, n * 2);
    const cached = this.names.get(o);
    const name = cached ?? utf16(this.bytes.subarray(o + 8, o + 8 + n * 2));
    if (cached === undefined) this.names.set(o, name);
    return { name, size: 8 + n * 2 + 2 };
  }
}

/** One substitution value of a template instance. */
interface SubValue { vt: number; off: number; size: number }

const MAX_DEPTH = 64;

class Decoder {
  pos: number;
  constructor(private c: ChunkCtx, start: number, private end: number, private depth = 0) {
    this.pos = start;
    if (depth > MAX_DEPTH) throw new BinXmlError('Binary XML nested too deeply');
  }

  private tok(): number {
    if (this.pos >= this.end) throw new BinXmlError('Binary XML ended early');
    return this.c.u8(this.pos);
  }

  /** Name at `off`; if it is stored right here (inline), step over it. */
  private nameAt(off: number): string {
    const r = this.c.name(off);
    if (off === this.pos) this.pos += r.size;
    return r.name;
  }

  /** A fragment or a stream of nodes up to end-of-stream. Returns template nodes (values unresolved). */
  nodes(): TNode[] {
    const out: TNode[] = [];
    while (this.pos < this.end) {
      const t = this.tok();
      if (t === 0x00) { this.pos++; break; }
      if (t === 0x0f) { this.pos += 4; continue; }
      if (t === 0x0c) { out.push(...this.templateInstance()); continue; }
      if ((t & 0xbf) === 0x01) { out.push(this.element()); continue; }
      out.push(...this.content(t));
    }
    return out;
  }

  /** Content tokens (value, CDATA, refs, PI, substitutions). */
  private content(t: number): TNode[] {
    const c = this.c;
    switch (t & 0xbf) {
      case 0x05: { // value text: type (1), length in chars (2), UTF-16
        const n = c.u16(this.pos + 2);
        c.need(this.pos + 4, n * 2);
        const text = utf16(c.bytes.subarray(this.pos + 4, this.pos + 4 + n * 2));
        this.pos += 4 + n * 2;
        return [{ t: 'text', text }];
      }
      case 0x07: { // CDATA
        const n = c.u16(this.pos + 1);
        c.need(this.pos + 3, n * 2);
        const text = utf16(c.bytes.subarray(this.pos + 3, this.pos + 3 + n * 2));
        this.pos += 3 + n * 2;
        return [{ t: 'cdata', text }];
      }
      case 0x08: { // character reference
        const v = c.u16(this.pos + 1);
        this.pos += 3;
        return [{ t: 'text', text: String.fromCharCode(v) }];
      }
      case 0x09: { // entity reference
        const off = c.u32(this.pos + 1);
        this.pos += 5;
        const name = this.nameAt(off);
        return [{ t: 'text', text: ENTITIES[name] ?? `&${name};` }];
      }
      case 0x0a: { // processing instruction target, then data (0x0b)
        const off = c.u32(this.pos + 1);
        this.pos += 5;
        const target = this.nameAt(off);
        let data = '';
        if (this.pos < this.end && c.u8(this.pos) === 0x0b) {
          const n = c.u16(this.pos + 1);
          data = utf16(c.bytes.subarray(this.pos + 3, this.pos + 3 + n * 2));
          this.pos += 3 + n * 2;
        }
        return [{ t: 'pi', text: `${target} ${data}`.trim() }];
      }
      case 0x0d:
      case 0x0e: { // normal / optional substitution: id (2), value type (1)
        const id = c.u16(this.pos + 1);
        const vt = c.u8(this.pos + 3);
        this.pos += 4;
        return [{ t: 'sub', id, vt, optional: (t & 0xbf) === 0x0e }];
      }
      default:
        throw new BinXmlError(`Unknown binary XML token 0x${t.toString(16).padStart(2, '0')} at chunk offset ${this.pos}`);
    }
  }

  private element(): TNode {
    const c = this.c;
    const t = c.u8(this.pos);
    // token (1), dependency id (2), data size (4), name offset (4)
    const nameOff = c.u32(this.pos + 7);
    this.pos += 11;
    const name = this.nameAt(nameOff);
    const el: Extract<TNode, { t: 'el' }> = { t: 'el', name, attrs: [], children: [] };
    if (t & 0x40) {
      this.pos += 4; // attribute list size
      while ((this.tok() & 0xbf) === 0x06) {
        const aOff = c.u32(this.pos + 1);
        this.pos += 5;
        const aName = this.nameAt(aOff);
        const parts: TPart[] = [];
        for (;;) {
          const v = this.tok() & 0xbf;
          if (v !== 0x05 && v !== 0x08 && v !== 0x09 && v !== 0x0d && v !== 0x0e) break;
          for (const n of this.content(this.tok())) parts.push(n.t === 'sub' ? n : { t: 'text', text: (n as { text: string }).text });
        }
        el.attrs.push({ name: aName, parts });
      }
    }
    const close = this.tok();
    this.pos++;
    if (close === 0x03) return el; // close empty element
    if (close !== 0x02) throw new BinXmlError(`Expected the end of a start tag at chunk offset ${this.pos - 1}`);
    for (;;) {
      const k = this.tok();
      if (k === 0x04) { this.pos++; break; }
      if ((k & 0xbf) === 0x01) el.children.push(this.element());
      else if (k === 0x0c) el.children.push(...this.templateInstance());
      else el.children.push(...this.content(k));
    }
    return el;
  }

  /**
   * Template instance: unknown (1), template id (4), definition offset (4).
   * When the definition sits right here it is inline: next offset (4),
   * GUID (16), data size (4), data. Then the values: count (4), count
   * descriptors of size (2) + type (1) + 0 (1), then the value bytes.
   */
  private templateInstance(): TNode[] {
    const c = this.c;
    const defOff = c.u32(this.pos + 6);
    this.pos += 10;
    let tpl = c.templates.get(defOff);
    if (defOff === this.pos) {
      const size = c.u32(this.pos + 20);
      if (!tpl) tpl = parseTemplate(c, defOff, this.depth);
      this.pos += 24 + size;
    } else if (!tpl) {
      tpl = parseTemplate(c, defOff, this.depth);
    }
    const count = c.u32(this.pos);
    if (count > 4096) throw new BinXmlError(`Template instance claims ${count} values`);
    this.pos += 4;
    const vals: SubValue[] = [];
    let off = this.pos + count * 4;
    for (let i = 0; i < count; i++) {
      const size = c.u16(this.pos + i * 4);
      const vt = c.u8(this.pos + i * 4 + 2);
      vals.push({ vt, off, size });
      off += size;
    }
    c.need(this.pos, off - this.pos);
    this.pos = off;
    return [{ t: 'inst', tpl, vals } as unknown as TNode];
  }
}

function parseTemplate(c: ChunkCtx, defOff: number, depth: number): TNode[] {
  const size = c.u32(defOff + 20);
  c.need(defOff + 24, size);
  c.templates.set(defOff, []); // guard against a template that refers to itself
  const nodes = new Decoder(c, defOff + 24, defOff + 24 + size, depth + 1).nodes();
  c.templates.set(defOff, nodes);
  return nodes;
}

const ENTITIES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };

/** Resolve template nodes into final XML nodes, filling substitutions. */
function resolve(c: ChunkCtx, nodes: TNode[], vals: SubValue[] | null, depth: number): XNode[] {
  if (depth > MAX_DEPTH) throw new BinXmlError('Binary XML nested too deeply');
  const out: XNode[] = [];
  for (const n of nodes) {
    const inst = n as unknown as { t: string; tpl: TNode[]; vals: SubValue[] };
    if (inst.t === 'inst') { out.push(...resolve(c, inst.tpl, inst.vals, depth + 1)); continue; }
    if (n.t === 'el') {
      const attrs: { name: string; value: string }[] = [];
      for (const a of n.attrs) {
        let value = '';
        let present = a.parts.length === 0;
        for (const p of a.parts) {
          if (p.t === 'text') { value += p.text; present = true; continue; }
          const v = vals?.[p.id];
          if (!v || (p.optional && (v.vt === 0 || v.size === 0))) continue;
          present = true;
          value += valueText(c, v, depth);
        }
        if (present) attrs.push({ name: a.name, value });
      }
      // An element whose only content is an array value is written once per
      // item, as Windows renders it (e.g. <Data>a</Data><Data>b</Data>).
      const only = n.children.length === 1 && n.children[0].t === 'sub' ? n.children[0] : undefined;
      const av = only && only.t === 'sub' ? vals?.[only.id] : undefined;
      if (av && av.vt & 0x80 && av.size > 0 && (av.vt & 0x7f) !== 0x21) {
        c.need(av.off, av.size);
        for (const item of arrayItems(av.vt, c.bytes.subarray(av.off, av.off + av.size))) out.push({ t: 'el', name: n.name, attrs, children: [{ t: 'text', text: item, vt: av.vt & 0x7f }] });
        continue;
      }
      out.push({ t: 'el', name: n.name, attrs, children: resolve(c, n.children, vals, depth) });
    } else if (n.t === 'sub') {
      const v = vals?.[n.id];
      if (!v) continue;
      if (n.optional && (v.vt === 0 || v.size === 0)) continue;
      if ((v.vt & 0x7f) === 0x21) {
        // Embedded binary XML: decode it in place.
        out.push(...resolve(c, new Decoder(c, v.off, v.off + v.size, depth + 1).nodes(), null, depth + 1));
      } else {
        out.push({ t: 'text', text: valueText(c, v, depth), vt: v.vt });
      }
    } else out.push(n as XNode);
  }
  return mergeText(out);
}

function mergeText(nodes: XNode[]): XNode[] {
  const out: XNode[] = [];
  for (const n of nodes) {
    const last = out[out.length - 1];
    if (n.t === 'text' && last && last.t === 'text' && last.vt === undefined && n.vt === undefined) last.text += n.text;
    else out.push(n.t === 'text' ? { ...n } : n);
  }
  return out;
}

const hexLower = (n: bigint | number) => '0x' + n.toString(16);

/** Text of one value, as Windows renders it in event XML (no time zone applied). */
function valueText(c: ChunkCtx, v: SubValue, depth: number): string {
  c.need(v.off, v.size);
  const b = c.bytes.subarray(v.off, v.off + v.size);
  return formatValue(v.vt, b, (bb) => {
    // BinXml inside an array or attribute: decode and flatten to text.
    const nodes = resolve(c, new Decoder(c, bb.byteOffset - c.bytes.byteOffset, bb.byteOffset - c.bytes.byteOffset + bb.length, depth + 1).nodes(), null, depth + 1);
    return nodes.map(nodeText).join('');
  });
}

const FIXED: Record<number, number> = { 0x03: 1, 0x04: 1, 0x05: 2, 0x06: 2, 0x07: 4, 0x08: 4, 0x09: 8, 0x0a: 8, 0x0b: 4, 0x0c: 8, 0x0d: 4, 0x0f: 16, 0x11: 8, 0x12: 16, 0x14: 4, 0x15: 8 };

/** Items of an array value (type with the 0x80 flag). */
export function arrayItems(vt: number, b: Uint8Array): string[] {
  const base = vt & 0x7f;
  const strings = (s: string) => {
    const a = s.split('\u0000');
    if (a.length > 1 && a[a.length - 1] === '') a.pop();
    return a;
  };
  if (base === 0x01) return strings(utf16(b));
  if (base === 0x02) return strings(latin1(b));
  const size = base === 0x10 ? (b.length % 8 === 0 ? 8 : 4) : FIXED[base] ?? 0;
  if (!size) return [hexUpper(b)];
  const parts: string[] = [];
  for (let o = 0; o + size <= b.length; o += size) parts.push(formatValue(base, b.subarray(o, o + size)));
  return parts;
}

export function formatValue(vt: number, b: Uint8Array, binxml?: (b: Uint8Array) => string): string {
  if (vt & 0x80) return arrayItems(vt, b).join(', ');
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const has = (n: number) => b.length >= n;
  switch (vt) {
    case 0x00: return '';
    case 0x01: return stripNul(utf16(b));
    case 0x02: return stripNul(latin1(b));
    case 0x03: return has(1) ? String(dv.getInt8(0)) : '';
    case 0x04: return has(1) ? String(dv.getUint8(0)) : '';
    case 0x05: return has(2) ? String(dv.getInt16(0, true)) : '';
    case 0x06: return has(2) ? String(dv.getUint16(0, true)) : '';
    case 0x07: return has(4) ? String(dv.getInt32(0, true)) : '';
    case 0x08: return has(4) ? String(dv.getUint32(0, true)) : '';
    case 0x09: return has(8) ? String(dv.getBigInt64(0, true)) : '';
    case 0x0a: return has(8) ? String(dv.getBigUint64(0, true)) : '';
    case 0x0b: return has(4) ? String(dv.getFloat32(0, true)) : '';
    case 0x0c: return has(8) ? String(dv.getFloat64(0, true)) : '';
    case 0x0d: return has(4) ? (dv.getUint32(0, true) ? 'true' : 'false') : '';
    case 0x0e: return hexUpper(b);
    case 0x0f: return has(16) ? guidAt(b) : hexUpper(b);
    case 0x10: return b.length === 8 ? '0x' + dv.getBigUint64(0, true).toString(16).padStart(16, '0') : has(4) ? '0x' + dv.getUint32(0, true).toString(16).padStart(8, '0') : hexUpper(b);
    case 0x11: return has(8) ? filetimeToString(dv.getBigUint64(0, true)) : '';
    case 0x12: return has(16) ? systemtimeText(dv) : '';
    case 0x13: return sidText(b);
    case 0x14: return has(4) ? hexLower(dv.getUint32(0, true)) : '';
    case 0x15: return has(8) ? hexLower(dv.getBigUint64(0, true)) : '';
    case 0x21: return binxml ? binxml(b) : hexUpper(b);
    default: return hexUpper(b);
  }
}

function stripNul(s: string): string {
  return s.replace(/\u0000+$/, '');
}

function hexUpper(b: Uint8Array): string {
  let s = '';
  for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, '0');
  return s.toUpperCase();
}

const p2 = (n: number) => String(n).padStart(2, '0');

/** SYSTEMTIME: year, month, day of week, day, hour, minute, second, milliseconds. */
function systemtimeText(dv: DataView): string {
  const g = (i: number) => dv.getUint16(i * 2, true);
  if (!g(0) && !g(1) && !g(3)) return '';
  return `${String(g(0)).padStart(4, '0')}-${p2(g(1))}-${p2(g(3))} ${p2(g(4))}:${p2(g(5))}:${p2(g(6))}.${String(g(7)).padStart(3, '0')}`;
}

export function sidText(b: Uint8Array): string {
  if (b.length < 8) return hexUpper(b);
  const n = b[1];
  if (b.length < 8 + n * 4) return hexUpper(b);
  let auth = 0n;
  for (let i = 2; i < 8; i++) auth = (auth << 8n) | BigInt(b[i]);
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let s = `S-${b[0]}-${auth}`;
  for (let i = 0; i < n; i++) s += `-${dv.getUint32(8 + i * 4, true)}`;
  return s;
}

/** Plain text of a node and everything under it. */
export function nodeText(n: XNode): string {
  if (n.t === 'el') return n.children.map(nodeText).join('');
  return n.text;
}

/** Decode one record's binary XML (chunk offsets `start`..`end`). */
export function decodeRecord(c: ChunkCtx, start: number, end: number): XNode[] {
  return resolve(c, new Decoder(c, start, end).nodes(), null, 0);
}

const esc = (s: string, attr = false) => s.replace(/[&<>"]/g, (ch) => (ch === '&' ? '&amp;' : ch === '<' ? '&lt;' : ch === '>' ? '&gt;' : attr ? '&quot;' : ch));

/** Indented XML text of decoded nodes. */
export function toXml(nodes: XNode[], indent = ''): string {
  let s = '';
  for (const n of nodes) {
    if (n.t === 'text') { if (n.text !== '') s += `${indent}${esc(n.text)}\n`; continue; }
    if (n.t === 'cdata') { s += `${indent}<![CDATA[${n.text}]]>\n`; continue; }
    if (n.t === 'pi') { s += `${indent}<?${n.text}?>\n`; continue; }
    if (n.t !== 'el') continue;
    const attrs = n.attrs.map((a) => ` ${a.name}="${esc(a.value, true)}"`).join('');
    if (!n.children.length) { s += `${indent}<${n.name}${attrs} />\n`; continue; }
    if (n.children.every((c) => c.t === 'text')) {
      s += `${indent}<${n.name}${attrs}>${esc(n.children.map(nodeText).join(''))}</${n.name}>\n`;
      continue;
    }
    s += `${indent}<${n.name}${attrs}>\n${toXml(n.children, indent + '  ')}${indent}</${n.name}>\n`;
  }
  return s;
}
