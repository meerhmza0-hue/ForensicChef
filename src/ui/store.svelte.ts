import type { FileInfo, FromWorker, LogRecord } from '../core/types';
import ParserWorker from '../core/worker?worker';

export type View = 'records' | 'attacks' | 'sessions' | 'privilege' | 'overview';

class Store {
  /** Raw (non-deep-reactive) for performance: replaced wholesale on change. */
  records = $state.raw<LogRecord[]>([]);
  files = $state<FileInfo[]>([]);
  pending = $state<{ id: number; name: string }[]>([]);
  errors = $state<string[]>([]);
  /** One line per unpacked archive: what was in it and what was skipped. */
  notes = $state<string[]>([]);
  view = $state<View>('overview');
  query = $state('');
  hiddenFiles = $state<number[]>([]);

  private worker: Worker | null = null;
  private nextId = 1;
  private buffers = new Map<number, LogRecord[]>();
  /** Original File per id, kept so a file can be re-parsed (e.g. after the user sets its year). */
  private sources = new Map<number, File>();

  private getWorker(): Worker {
    if (this.worker) return this.worker;
    const w = new ParserWorker();
    w.onmessage = (ev: MessageEvent<FromWorker>) => this.onMessage(ev.data);
    this.worker = w;
    return w;
  }

  private onMessage(m: FromWorker) {
    if (m.type === 'batch') {
      let buf = this.buffers.get(m.fileId);
      if (!buf) this.buffers.set(m.fileId, (buf = []));
      for (const r of m.records) buf.push(r);
    } else if (m.type === 'done') {
      const recs = this.buffers.get(m.info.id) ?? [];
      this.buffers.delete(m.info.id);
      this.records = mergeByTime(this.records, recs);
      this.files.push(m.info);
      this.pending = this.pending.filter((p) => p.id !== m.info.id);
    } else if (m.type === 'expanded') {
      this.pending = this.pending.filter((p) => p.id !== m.fileId);
      const skipped = Object.entries(m.skipped).map(([why, n]) => `${n} ${why}`).join(', ');
      this.notes.push(`${m.name}: ${m.kind} archive, ${m.files.length} file${m.files.length === 1 ? '' : 's'}${skipped ? ` (skipped ${skipped})` : ''}`);
      this.addFiles(m.files, undefined, m.depth + 1);
    } else {
      this.buffers.delete(m.fileId);
      this.errors.push(`${m.name}: ${m.message}`);
      this.pending = this.pending.filter((p) => p.id !== m.fileId);
    }
  }

  addFiles(list: FileList | File[], parser?: string, depth = 0) {
    for (const file of Array.from(list)) {
      const id = this.nextId++;
      this.pending.push({ id, name: file.name });
      this.sources.set(id, file);
      this.getWorker().postMessage({ type: 'parse', file, fileId: id, parser, depth });
    }
  }

  reparse(id: number, parser: string, file: File) {
    this.removeFile(id);
    this.addFiles([file], parser);
  }

  /**
   * Re-parse one file with a year the user supplied for its year-less stamps
   * (undefined clears it). Keeps the file's id, so visibility and grouping stay.
   */
  setYear(id: number, year: number | undefined) {
    const file = this.sources.get(id);
    const info = this.files.find((f) => f.id === id);
    if (!file || !info) return;
    this.records = this.records.filter((r) => r.file !== id);
    this.files = this.files.filter((f) => f.id !== id);
    this.pending.push({ id, name: file.name });
    this.getWorker().postMessage({ type: 'parse', file, fileId: id, parser: info.parser, year });
  }

  removeFile(id: number) {
    this.sources.delete(id);
    this.records = this.records.filter((r) => r.file !== id);
    this.files = this.files.filter((f) => f.id !== id);
    this.hiddenFiles = this.hiddenFiles.filter((x) => x !== id);
  }

  clear() {
    this.records = [];
    this.files = [];
    this.errors = [];
    this.notes = [];
    this.sources.clear();
    this.pending = [];
    this.hiddenFiles = [];
    this.worker?.terminate();
    this.worker = null;
  }

  removeFiles(ids: number[]) {
    const drop = new Set(ids);
    for (const id of ids) this.sources.delete(id);
    this.records = this.records.filter((r) => !drop.has(r.file));
    this.files = this.files.filter((f) => !drop.has(f.id));
    this.hiddenFiles = this.hiddenFiles.filter((x) => !drop.has(x));
  }

  /** Show or hide several files at once (a rotated-log group). */
  setVisible(ids: number[], visible: boolean) {
    const rest = this.hiddenFiles.filter((x) => !ids.includes(x));
    this.hiddenFiles = visible ? rest : [...rest, ...ids];
  }

  toggleFile(id: number) {
    this.hiddenFiles = this.hiddenFiles.includes(id) ? this.hiddenFiles.filter((x) => x !== id) : [...this.hiddenFiles, id];
  }

  /** Jump to the records view with a filter — the "pivot" used by every analysis view. */
  pivot(q: string) {
    this.query = q;
    this.view = 'records';
  }
}

/** Stable merge of two time-sorted-ish arrays; records without a timestamp keep file order at the end. */
function mergeByTime(a: LogRecord[], b: LogRecord[]): LogRecord[] {
  const key = (r: LogRecord) => r.ts ?? Infinity;
  const bs = [...b].sort((x, y) => key(x) - key(y) || x.i - y.i);
  if (!a.length) return bs;
  const out: LogRecord[] = new Array(a.length + bs.length);
  let i = 0, j = 0, k = 0;
  while (i < a.length && j < bs.length) out[k++] = key(a[i]) <= key(bs[j]) ? a[i++] : bs[j++];
  while (i < a.length) out[k++] = a[i++];
  while (j < bs.length) out[k++] = bs[j++];
  return out;
}

export const store = new Store();

/** Save data to the user's disk. Uses a local blob URL; nothing leaves the browser. */
export function download(name: string, text: string, type = 'text/plain') {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
