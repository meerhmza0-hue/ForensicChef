/**
 * One FILE record (from $MFT, or a record image inside a $LogFile
 * InitializeFileRecordSegment operation). Fixups go to a private copy.
 */
import { guidAt, latin1, utf16 } from '../../core/bytes';
import { applyFixups, attributes, dv, fileRef, parseFileName, parseStdInfo, type AttrRecord, type FileName, type FileRef, type StdInfo } from './structs';

export interface AdsInfo {
  name: string;
  size: number;
  resident: boolean;
  /** Text of a small resident stream (Zone.Identifier and similar). */
  text?: string;
}

export interface FileRecord {
  /** "FILE", "BAAD" or other text found at offset 0. */
  signature: string;
  /** false when an update sequence check value did not match (torn write). */
  fixupOk: boolean;
  lsn: bigint;
  seq: number;
  links: number;
  flags: number;
  usedSize: number;
  allocatedSize: number;
  base: FileRef;
  nextAttrId: number;
  /** Record number stored in the header (Windows XP and later). */
  recordNumber?: number;
  attrs: AttrRecord[];
  si?: StdInfo;
  fns: FileName[];
  /** Size of the unnamed $DATA stream (real size). */
  dataSize?: number;
  dataResident?: boolean;
  ads: AdsInfo[];
  objectId?: string;
  reparseTag?: number;
  reparseTarget?: string;
  /** Names of $LOGGED_UTILITY_STREAM attributes (e.g. $TXF_DATA, $EFS). */
  loggedStreams: string[];
  hasAttributeList: boolean;
  bytes: Uint8Array;
}

export const RECORD_FLAGS: [number, string][] = [[1, 'InUse'], [2, 'Directory'], [4, 'Extension'], [8, 'IndexView']];

function zoneText(b: Uint8Array): string {
  // Zone.Identifier is ANSI text; show it as stored with line breaks kept.
  let s = latin1(b);
  if (b.length >= 2 && b[0] === 0xff && b[1] === 0xfe) s = utf16(b.subarray(2));
  return s.replace(/\u0000+$/, '');
}

function reparseTarget(b: Uint8Array, o: number, len: number): { tag: number; target?: string } | undefined {
  if (len < 8 || o + 8 > b.length) return undefined;
  const v = dv(b);
  const tag = v.getUint32(o, true);
  if (tag !== 0xa000000c && tag !== 0xa0000003) return { tag };
  const base = o + 8 + (tag === 0xa000000c ? 12 : 8);
  if (o + 16 > b.length) return { tag };
  const subOff = v.getUint16(o + 8, true);
  const subLen = v.getUint16(o + 10, true);
  const prOff = v.getUint16(o + 12, true);
  const prLen = v.getUint16(o + 14, true);
  const read = (off: number, n: number) => (n && base + off + n <= b.length ? utf16(b.subarray(base + off, base + off + n)) : '');
  const print = read(prOff, prLen);
  const sub = read(subOff, subLen);
  return { tag, target: print || sub };
}

/**
 * Parse one FILE record. `raw` is not modified. `fixups` false is for
 * record images inside $LogFile, which are stored without them.
 */
export function parseFileRecord(raw: Uint8Array, fixups = true): FileRecord | undefined {
  if (raw.length < 0x30) return undefined;
  const signature = latin1(raw.subarray(0, 4));
  if (signature !== 'FILE' && signature !== 'BAAD') return undefined;
  const { bytes, ok } = fixups ? applyFixups(raw) : { bytes: raw.slice(), ok: true };
  const v = dv(bytes);
  const first = v.getUint16(0x14, true);
  const used = v.getUint32(0x18, true);
  const rec: FileRecord = {
    signature,
    fixupOk: ok,
    lsn: v.getBigUint64(8, true),
    seq: v.getUint16(0x10, true),
    links: v.getUint16(0x12, true),
    flags: v.getUint16(0x16, true),
    usedSize: used,
    allocatedSize: v.getUint32(0x1c, true),
    base: fileRef(v, 0x20),
    nextAttrId: v.getUint16(0x28, true),
    attrs: [],
    fns: [],
    ads: [],
    loggedStreams: [],
    hasAttributeList: false,
    bytes,
  };
  if (first >= 0x30) rec.recordNumber = v.getUint32(0x2c, true);
  if (first < 0x18 || first >= bytes.length) return rec;
  rec.attrs = attributes(bytes, first, Math.min(bytes.length, used || bytes.length));
  for (const a of rec.attrs) {
    const res = !a.nonResident && a.valueOffset !== undefined && a.valueLength !== undefined;
    switch (a.type) {
      case 0x10:
        if (res) rec.si = parseStdInfo(bytes, a.valueOffset!, a.valueLength!);
        break;
      case 0x20:
        rec.hasAttributeList = true;
        break;
      case 0x30:
        if (res) {
          const fn = parseFileName(bytes, a.valueOffset!, a.valueLength!);
          if (fn) rec.fns.push(fn);
        }
        break;
      case 0x40:
        if (res && a.valueLength! >= 16) rec.objectId = guidAt(bytes, a.valueOffset!);
        break;
      case 0x80: {
        const size = a.nonResident ? Number(a.realSize ?? 0n) : a.valueLength ?? 0;
        if (!a.name) {
          // Only the first piece (start VCN 0) carries the stream sizes.
          if (!a.nonResident || a.startVcn === 0n) {
            rec.dataSize = size;
            rec.dataResident = !a.nonResident;
          }
        } else if (!a.nonResident || a.startVcn === 0n) {
          const ads: AdsInfo = { name: a.name, size, resident: !a.nonResident };
          if (res && a.valueLength! <= 4096 && /zone\.identifier|smartscreen/i.test(a.name)) ads.text = zoneText(bytes.subarray(a.valueOffset!, a.valueOffset! + a.valueLength!));
          else if (a.nonResident && /zone\.identifier|smartscreen/i.test(a.name)) ads.text = '(Not in $MFT: this stream is stored in clusters outside the record)';
          rec.ads.push(ads);
        }
        break;
      }
      case 0xc0:
        if (res) {
          const r = reparseTarget(bytes, a.valueOffset!, a.valueLength!);
          if (r) {
            rec.reparseTag = r.tag;
            rec.reparseTarget = r.target;
          }
        }
        break;
      case 0x100:
        rec.loggedStreams.push(a.name || '(no name)');
        break;
    }
  }
  return rec;
}

/** The name Windows shows: Windows or Windows+DOS namespace first, then POSIX, then DOS. */
export function preferredName(fns: FileName[]): FileName | undefined {
  return fns.find((f) => f.namespace === 1 || f.namespace === 3) ?? fns.find((f) => f.namespace === 0) ?? fns[0];
}
