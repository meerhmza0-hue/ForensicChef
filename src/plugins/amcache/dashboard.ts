/**
 * Dashboard findings for Amcache. Each one is a plain fact from the stored
 * values (a path or name match, a flag), never a verdict.
 */
import { REMOTE_VPN_NAMES } from '../../core/remote-tools';
import type { AmcacheModel, AmRow, CatId } from './model';

/** File entries that have a path, newest key last write first. */
export function newestFiles(m: AmcacheModel, n = 10): AmRow[] {
  const files = [...(m.category('assoc')?.rows ?? []), ...(m.category('unassoc')?.rows ?? [])].filter((r) => r.cells.LowerCaseLongPath);
  return files.sort((a, b) => (a.key.lastWritten < b.key.lastWritten ? 1 : a.key.lastWritten > b.key.lastWritten ? -1 : 0)).slice(0, n);
}

/** Folders where programs are often dropped or run by a user. */
export const USER_FOLDER_RE = /\\users\\|\\temp\\|\\tmp\\|\\downloads\\|\\appdata\\|\\\$recycle\.bin\\|\\perflogs\\|\\programdata\\[^\\]+\.exe$/i;

export function filesInUserFolders(m: AmcacheModel): AmRow[] {
  const files = [...(m.category('assoc')?.rows ?? []), ...(m.category('unassoc')?.rows ?? [])];
  return files.filter((r) => USER_FOLDER_RE.test(r.cells.LowerCaseLongPath ?? ''))
    .sort((a, b) => (a.key.lastWritten < b.key.lastWritten ? 1 : -1));
}

export interface RemoteHit {
  tool: string;
  cat: CatId;
  row: AmRow;
  /** The stored text that matched. */
  text: string;
}

/** Program, file, shortcut and driver names matching the remote access and VPN list. */
export function remoteAndVpn(m: AmcacheModel): RemoteHit[] {
  const out: RemoteHit[] = [];
  const look: [CatId, (r: AmRow) => string][] = [
    ['programs', (r) => `${r.cells.Name ?? ''} ${r.cells.Publisher ?? ''}`],
    ['assoc', (r) => r.cells.LowerCaseLongPath || r.cells.Name || ''],
    ['unassoc', (r) => r.cells.LowerCaseLongPath || r.cells.Name || ''],
    ['driverBinaries', (r) => `${r.key.name} ${r.cells.Product ?? ''}`],
  ];
  for (const [cat, text] of look) {
    for (const r of m.category(cat)?.rows ?? []) {
      const t = text(r).trim();
      if (!t) continue;
      for (const [re, tool] of REMOTE_VPN_NAMES) {
        if (re.test(t)) { out.push({ tool, cat, row: r, text: t }); break; }
      }
    }
  }
  return out;
}

/** Drivers with DriverInBox = 0 (not shipped with Windows), unsigned ones first. */
export function nonInboxDrivers(m: AmcacheModel): AmRow[] {
  const rows = (m.category('driverBinaries')?.rows ?? []).filter((r) => r.cells.DriverInBox === '0');
  return rows.sort((a, b) => Number(a.cells.DriverSigned === '1') - Number(b.cells.DriverSigned === '1') || (a.cells.DriverName ?? '').localeCompare(b.cells.DriverName ?? ''));
}

/**
 * Sort key for the stored date text "MM/DD/YYYY HH:MM:SS" (used only to
 * order rows; the text itself is shown unchanged). Text that is not a real
 * date gives ''.
 */
export function dateSortKey(text: string): string {
  const m = /^(\d{2})\/(\d{2})\/(\d{4})(?: (\d{2}):(\d{2}):(\d{2}))?$/.exec(text.trim());
  if (!m) return '';
  const mo = Number(m[1]);
  const d = Number(m[2]);
  if (mo < 1 || mo > 12 || d < 1 || d > 31) return '';
  return `${m[3]}-${m[1]}-${m[2]} ${m[4] ?? '00'}:${m[5] ?? '00'}:${m[6] ?? '00'}`;
}

/** Programs with an InstallDate, newest first. */
export function newestInstalls(m: AmcacheModel, n = 10): AmRow[] {
  return (m.category('programs')?.rows ?? [])
    .map((r) => ({ r, k: dateSortKey(r.cells.InstallDate ?? '') }))
    .filter((x) => x.k)
    .sort((a, b) => (a.k < b.k ? 1 : a.k > b.k ? -1 : 0))
    .slice(0, n)
    .map((x) => x.r);
}
