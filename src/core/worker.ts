/// <reference lib="webworker" />
import type { FromWorker, LogRecord, ToWorker } from './types';
import { unwrap } from './decompress';
import { readArchive } from './archive';
import { isYearless } from './time';

const MAX_DEPTH = 3;
import { PARSERS, baseName, pickParser } from '../parsers';

const post = (m: FromWorker) => (self as unknown as DedicatedWorkerGlobalScope).postMessage(m);

self.onmessage = async (ev: MessageEvent<ToWorker>) => {
  const msg = ev.data;
  if (msg.type !== 'parse') return;
  const { file, fileId } = msg;
  const t0 = performance.now();
  try {
    const raw = new Uint8Array(await file.arrayBuffer());
    const { data, chain } = await unwrap(raw);
    const depth = msg.depth ?? 0;
    const archive = depth < MAX_DEPTH ? await readArchive(data) : null;
    if (archive) {
      // Members are named "<archive>/<path inside>", so the same log from two archives stays apart.
      const files = archive.entries.map((e) => new File([e.data as BlobPart], `${file.name}/${e.path}`, { lastModified: e.mtime || file.lastModified }));
      post({ type: 'expanded', fileId, name: file.name, kind: [archive.kind, ...chain.reverse().map((c) => (c === 'gzip' ? 'gz' : c === 'zstd' ? 'zst' : c))].join('.'), depth, files, skipped: archive.skipped });
      return;
    }
    const name = baseName(file.name);
    const parser = (msg.parser && PARSERS.find((p) => p.id === msg.parser)) || pickParser(data.subarray(0, 65536), name);
    let records = 0;
    let errors = 0;
    let yearless = 0;
    parser.parse(data, { fileName: name, lastModified: file.lastModified, fileId, year: msg.year }, (batch: LogRecord[]) => {
      records += batch.length;
      for (const r of batch) {
        if (r.fields.unparsed) errors++;
        if (isYearless(r.ts)) yearless++;
      }
      post({ type: 'batch', fileId, records: batch });
    });
    post({
      type: 'done',
      info: { id: fileId, name: file.name, size: file.size, parser: parser.id, compressed: chain.join('+') || null,
        records, errors, yearless, year: msg.year, ms: Math.round(performance.now() - t0) },
    });
  } catch (e) {
    post({ type: 'error', fileId, name: file.name, message: e instanceof Error ? e.message : String(e) });
  }
};
