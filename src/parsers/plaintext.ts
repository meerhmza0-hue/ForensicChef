import type { LogRecord, ParserPlugin } from '../core/types';
import { lines, textRatio } from '../core/text';
import { parseIso } from './syslog';

const RE_LEAD_TS = /^\[?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\]?\s*/;

/** Fallback: one record per line, picking up a leading ISO timestamp if present. */
export const plaintextParser: ParserPlugin = {
  id: 'plaintext',
  name: 'Plain text (line per record)',
  detect(head) {
    return textRatio(head) > 0.85 ? 0.1 : 0;
  },
  parse(data, ctx, emit) {
    let batch: LogRecord[] = [];
    let i = 0;
    for (const line of lines(data)) {
      if (!line) continue;
      const rec: LogRecord = { i: i++, file: ctx.fileId, message: line, raw: line, fields: {} };
      const m = RE_LEAD_TS.exec(line);
      if (m) {
        rec.ts = parseIso(m[1].replace(',', '.'));
        rec.message = line.slice(m[0].length);
      }
      batch.push(rec);
      if (batch.length >= 5000) { emit(batch); batch = []; }
    }
    if (batch.length) emit(batch);
  },
};
