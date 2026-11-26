import type { ParserPlugin } from '../core/types';
import { plaintextParser } from './plaintext';
import { syslogParser } from './syslog';
import { utmpParser } from './utmp';

/** Registry of parser plugins. Add new formats here. */
export const PARSERS: ParserPlugin[] = [utmpParser, syslogParser, plaintextParser];

export function pickParser(head: Uint8Array, fileName: string): ParserPlugin {
  let best = plaintextParser;
  let score = 0;
  for (const p of PARSERS) {
    const s = p.detect(head, fileName);
    if (s > score) { score = s; best = p; }
  }
  return best;
}

/** Strip rotation/compression suffixes: "auth.log.2.gz" -> "auth.log". */
export function baseName(name: string): string {
  return name.replace(/\.(gz|z|zz|deflate)$/i, '').replace(/[.-]\d+$/, '').replace(/[.-]\d{8}$/, '');
}
