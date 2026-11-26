import type { ParserPlugin } from '../core/types';
import { accessLogParser } from './access';
import { accountsParser } from './accounts';
import { auditdParser } from './auditd';
import { historyParser } from './history';
import { journalParser } from './journal';
import { lastlogParser } from './lastlog';
import { packagesParser } from './packages';
import { plaintextParser } from './plaintext';
import { syslogParser } from './syslog';
import { utmpParser } from './utmp';

/**
 * Registry of parser plugins. Add new formats here.
 * Order matters on ties: specific formats come before syslog because several of them
 * (dpkg.log, yum.log, dnf.rpm.log) also satisfy the generic syslog line patterns.
 */
export const PARSERS: ParserPlugin[] = [
  journalParser, lastlogParser, utmpParser, auditdParser, accessLogParser, packagesParser, accountsParser, historyParser,
  syslogParser, plaintextParser,
];

export function pickParser(head: Uint8Array, fileName: string): ParserPlugin {
  let best = plaintextParser;
  let score = 0;
  for (const p of PARSERS) {
    const s = p.detect(head, fileName);
    if (s > score) { score = s; best = p; }
  }
  return best;
}

/** Strip directories and rotation/compression suffixes: "var/log/auth.log.2.gz" -> "auth.log". */
export function baseName(name: string): string {
  return name.slice(name.lastIndexOf('/') + 1).replace(/\.(gz|z|zz|deflate|xz|zst|bz2)$/i, '').replace(/[.-]\d+$/, '').replace(/[.-]\d{8}$/, '');
}
