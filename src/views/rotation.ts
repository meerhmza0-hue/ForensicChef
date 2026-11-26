/**
 * Group rotated copies of a log under the live file's name, the way logrotate
 * and journald name them:
 *   auth.log, auth.log.1, auth.log.2.gz          -> auth.log
 *   messages-20240301, messages-20240308.gz      -> messages      (dateext)
 *   system@0005f…-…-….journal, system@….journal~ -> system.journal
 *   passwd-, shadow.old                          -> passwd, shadow
 */
import type { FileInfo } from '../core/types';

const COMPRESSED = /\.(gz|tgz|xz|bz2|zst|lz4|z)$/i;
const NUMBERED = /\.\d{1,4}$/;
const DATED = /-\d{8}(\d{2})?$/;
const BACKUP = /(\.old|\.bak|-)$/i;
const JOURNAL = /^(.+?)@[^@]*\.journal~?$|^(.+?\.journal)~$/;

export interface Rotation { base: string; rank: number }

/** Base name and age rank (0 = the live file; larger = older). */
export function rotationOf(name: string): Rotation {
  const j = JOURNAL.exec(name);
  if (j) return j[1] ? { base: `${j[1]}.journal`, rank: 1 } : { base: j[2], rank: 1 };
  let base = name.replace(COMPRESSED, '');
  let rank = base === name ? 0 : 1;
  const num = NUMBERED.exec(base);
  if (num && base.length > num[0].length) {
    base = base.slice(0, num.index);
    rank = +num[0].slice(1) + 1;
  } else {
    const date = DATED.exec(base);
    if (date && base.length > date[0].length) {
      base = base.slice(0, date.index);
      // Newer dates are less old; keep them after numbered rotations either way.
      rank = 1e12 - +date[0].slice(1, 9);
    } else if (BACKUP.test(base) && base.length > 4) {
      base = base.replace(BACKUP, '');
      rank = Math.max(rank, 1);
    }
  }
  return { base, rank };
}

export interface FileGroup {
  key: string;
  /** Name shown in the collapsed row: the live file's name when it was dropped. */
  name: string;
  files: FileInfo[];
}

/** Group files by rotation base (and parser, so unrelated same-named files stay apart). */
export function groupRotated(files: FileInfo[]): FileGroup[] {
  const groups = new Map<string, FileGroup & { ranks: Map<number, number> }>();
  for (const f of files) {
    const { base, rank } = rotationOf(f.name);
    const key = `${f.parser}\u0000${base}`;
    let g = groups.get(key);
    if (!g) groups.set(key, (g = { key, name: base, files: [], ranks: new Map() }));
    g.files.push(f);
    g.ranks.set(f.id, rank);
  }
  return [...groups.values()].map(({ ranks, ...g }) => {
    g.files.sort((a, b) => ranks.get(a.id)! - ranks.get(b.id)! || a.name.localeCompare(b.name, undefined, { numeric: true }));
    if (g.files.length === 1) g.name = g.files[0].name;
    return g;
  });
}
