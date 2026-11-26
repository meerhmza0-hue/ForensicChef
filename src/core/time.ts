/**
 * Year-less timestamps ("Jan  4 15:16:01" in classic syslog, yum.log).
 *
 * The year is never guessed. Such records are stored in a reserved range of
 * years (YEARLESS_BASE + n, where n counts Dec -> Jan rollovers seen in the file)
 * so they still sort and chart correctly among themselves, and every display
 * shows them as "????-01-04 15:16:01". The user can set the real year per file.
 */
export const YEARLESS_BASE = 1200; // divisible by 400, so Feb 29 is valid in the base year
const YEARLESS_END = 1300;

export function isYearless(ts: number | undefined): boolean {
  return ts !== undefined && ts < Date.UTC(YEARLESS_END, 0, 1) && ts >= Date.UTC(YEARLESS_BASE, 0, 1);
}

const pad = (n: number, w = 2) => String(n).padStart(w, '0');

/** ISO-like text: "2024-03-01T10:00:00", or "????-03-01T10:00:00" (rollovers: "????+1-…"). */
function iso(ts: number): string {
  const d = new Date(ts);
  const y = d.getUTCFullYear();
  const year = y >= YEARLESS_BASE && y < YEARLESS_END ? (y === YEARLESS_BASE ? '????' : `????+${y - YEARLESS_BASE}`) : pad(y, 4);
  return `${year}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}T${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`;
}

/** Display form, second precision: "2024-03-01 10:00:00" / "????-03-01 10:00:00". */
export function fmtTime(ts?: number): string {
  if (!ts) return ''; // undefined, or 0 for "no usable timestamp"
  return iso(ts).replace('T', ' ');
}

/** Export form: full ISO 8601 for dated records; "--MM-DDThh:mm:ssZ" (ISO 8601, year omitted) otherwise. */
export function exportTime(ts?: number): string | null {
  if (ts === undefined) return null;
  if (!isYearless(ts)) return new Date(ts).toISOString();
  const s = iso(ts);
  return s.startsWith('????+') ? `${s}Z` : `--${s.slice(5)}Z`;
}

/** Filter-term form; parsed back by parseTimeTerm. */
export function timeTerm(ts: number): string {
  return iso(ts);
}

/** Parse "2024-03-01", "2024-03-01T10:00", "????-03-01T10:00:00", "????+1-01-02". */
export function parseTimeTerm(s: string): number | undefined {
  const m = /^(\d{4}|\?{4}(?:\+(\d+))?)-(\d{2})(?:-(\d{2})(?:[T ](\d{2})(?::(\d{2})(?::(\d{2}))?)?)?)?$/.exec(s);
  if (!m) return undefined;
  const year = m[1].startsWith('?') ? YEARLESS_BASE + +(m[2] ?? 0) : +m[1];
  return Date.UTC(year, +m[3] - 1, +(m[4] ?? 1), +(m[5] ?? 0), +(m[6] ?? 0), +(m[7] ?? 0));
}

/**
 * Clock for year-less stamps. With a user-supplied year it produces real times;
 * without one it produces year-less times. Either way a jump of more than six
 * months backwards (Dec -> Jan) is read as a new year, so ordering stays right.
 */
export class YearlessClock {
  private year: number;
  private prevMonth = -1;
  constructor(year?: number) {
    this.year = year ?? YEARLESS_BASE;
  }
  stamp(mon: number, day: number, h: number, mi: number, s: number): number {
    if (this.prevMonth >= 0 && mon < this.prevMonth - 6) this.year++;
    this.prevMonth = mon;
    return Date.UTC(this.year, mon, day, h, mi, s);
  }
}
