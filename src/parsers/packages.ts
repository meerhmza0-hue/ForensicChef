import type { LogRecord, ParserPlugin } from '../core/types';
import { headText, lines, textRatio } from '../core/text';
import { parseIso } from './syslog';
import { YearlessClock } from '../core/time';

/**
 * Package manager logs — what was installed, upgraded or removed, when, and (apt) by whom:
 *   dpkg   /var/log/dpkg.log          2024-03-01 10:00:00 install nmap:amd64 <none> 7.80
 *   apt    /var/log/apt/history.log   Start-Date / Commandline / Requested-By / Install: … blocks
 *   yum    /var/log/yum.log           Mar 01 10:00:00 Installed: nmap-7.80-1.el7.x86_64
 *   dnf    /var/log/dnf.rpm.log       2024-03-01T10:00:00+0000 SUBDEBUG Installed: nmap-…
 * Every package action becomes one record with event pkg_install / pkg_upgrade / pkg_remove / pkg_purge.
 */
type Flavor = 'dpkg' | 'apt' | 'yum' | 'dnf';

const RE_DPKG = /^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (install|upgrade|remove|purge|configure|trigproc|status|startup|conffile) (.*)$/;
const RE_APT = /^(Start-Date|Commandline|Requested-By|Install|Reinstall|Upgrade|Downgrade|Remove|Purge|End-Date|Error): ?(.*)$/;
const RE_YUM = /^([A-Z][a-z]{2}) {1,2}(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (Installed|Updated|Erased|Dep-Installed|Obsoleted|Reinstalled|Downgraded): (.*)$/;
const RE_DNF = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:?\d{2})?) (\w+) (Installed|Installing|Upgrade|Upgraded|Upgrading|Erase|Erased|Removed|Reinstall|Reinstalled|Downgrade|Downgraded|Obsolete|Obsoleted|Cleanup|Dep-Installed): (.*)$/;
const RES: Record<Flavor, RegExp> = { dpkg: RE_DPKG, apt: RE_APT, yum: RE_YUM, dnf: RE_DNF };
const MONTHS: Record<string, number> = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };

const ACTION: Record<string, string> = {
  install: 'install', Install: 'install', Installed: 'install', Installing: 'install', 'Dep-Installed': 'install',
  Reinstall: 'install', Reinstalled: 'install',
  upgrade: 'upgrade', Upgrade: 'upgrade', Upgraded: 'upgrade', Upgrading: 'upgrade', Updated: 'upgrade',
  Downgrade: 'downgrade', Downgraded: 'downgrade',
  remove: 'remove', Remove: 'remove', Erased: 'remove', Erase: 'remove', Removed: 'remove', Obsoleted: 'remove', Obsolete: 'remove',
  purge: 'purge', Purge: 'purge',
};

function ratio(sample: string[], re: RegExp) {
  return sample.filter((l) => re.test(l)).length / sample.length;
}

function sniff(sample: string[]): [Flavor, number] {
  let best: [Flavor, number] = ['dpkg', 0];
  for (const f of Object.keys(RES) as Flavor[]) {
    // apt history separates transactions with blank lines, which headText already drops.
    const r = ratio(sample, RES[f]);
    if (r > best[1]) best = [f, r];
  }
  return best;
}

/** "nmap:amd64 (7.80+dfsg1-2), libfoo:amd64 (1.0, 1.1, automatic)" → entries, splitting on top-level commas only. */
export function aptList(s: string): { pkg: string; versions: string[]; automatic: boolean }[] {
  const out: { pkg: string; versions: string[]; automatic: boolean }[] = [];
  const re = /\s*([^\s,(]+)\s*(?:\(([^)]*)\))?\s*,?/g;
  for (let m; (m = re.exec(s)) && m[0]; ) {
    const vs = (m[2] ?? '').split(',').map((x) => x.trim()).filter(Boolean);
    const automatic = vs.includes('automatic');
    out.push({ pkg: m[1], versions: vs.filter((v) => v !== 'automatic'), automatic });
  }
  return out;
}

export const packagesParser: ParserPlugin = {
  id: 'packages',
  name: 'Package logs (dpkg / apt / yum / dnf)',
  detect(head, fileName) {
    if (textRatio(head) < 0.9) return 0;
    const sample = headText(head).slice(0, 200);
    if (!sample.length) return 0;
    const [, r] = sniff(sample);
    if (r < 0.5) return 0;
    // These formats also look like syslog to the syslog detector, so claim ties decisively.
    return Math.min(1, r + (/(dpkg|apt|history|yum|dnf|rpm)/i.test(fileName) ? 0.1 : 0.05));
  },
  parse(data, ctx, emit) {
    const [fl] = sniff(headText(data).slice(0, 200));
    const years = new YearlessClock(ctx.year); // yum.log has no year; never guessed
    let batch: LogRecord[] = [];
    let i = 0;
    const push = (r: LogRecord) => { batch.push(r); if (batch.length >= 5000) { emit(batch); batch = []; } };
    const pkgRec = (raw: string, ts: number | undefined, verb: string, pkg: string, extra: LogRecord['fields'], app: string): LogRecord => {
      const action = ACTION[verb];
      const fields: LogRecord['fields'] = { package: pkg, action: action ?? verb, ...extra };
      if (action) fields.event = 'pkg_' + action;
      const ver = extra.version ?? extra.new_version;
      return { i: i++, file: ctx.fileId, ts, app, message: `${action ?? verb} ${pkg}${ver ? ` ${ver}` : ''}`, raw, fields };
    };

    if (fl === 'apt') {
      type Tx = { start?: number; end?: number; cmd?: string; user?: string; error?: string; ops: [string, string][]; raw: string[] };
      let tx: Tx = { ops: [], raw: [] };
      const flush = () => {
        if (!tx.raw.length) return;
        const base: LogRecord['fields'] = {};
        if (tx.cmd) base.command = tx.cmd;
        if (tx.user) { const m = /^(\S+)(?: \((\d+)\))?/.exec(tx.user); if (m) { base.user = m[1]; if (m[2]) base.uid = +m[2]; } }
        if (tx.error) base.error = tx.error;
        const raw = tx.raw.join('\n');
        let n = 0;
        for (const [verb, list] of tx.ops) for (const e of aptList(list)) {
          const extra: LogRecord['fields'] = { ...base };
          if (verb === 'Upgrade' || verb === 'Downgrade') { extra.old_version = e.versions[0] ?? ''; extra.new_version = e.versions[1] ?? ''; }
          else if (e.versions[0]) extra.version = e.versions[0];
          if (e.automatic) extra.automatic = 1;
          push(pkgRec(raw, tx.start, verb, e.pkg, extra, 'apt'));
          n++;
        }
        if (!n) push({ i: i++, file: ctx.fileId, ts: tx.start, app: 'apt', message: tx.cmd ?? 'apt transaction', raw, fields: { ...base, event: 'pkg_transaction' } });
        tx = { ops: [], raw: [] };
      };
      for (const line of lines(data)) {
        const m = RE_APT.exec(line);
        if (!m) { if (!line.trim()) flush(); else if (tx.raw.length) tx.raw.push(line); continue; }
        const [, key, val] = m;
        if (key === 'Start-Date') { flush(); tx.start = parseIso(val.replace(/\s+/, 'T')); }
        tx.raw.push(line);
        if (key === 'Commandline') tx.cmd = val;
        else if (key === 'Requested-By') tx.user = val;
        else if (key === 'Error') tx.error = val;
        else if (key === 'End-Date') tx.end = parseIso(val.replace(/\s+/, 'T'));
        else if (key !== 'Start-Date') tx.ops.push([key, val]);
      }
      flush();
    } else {
      for (const line of lines(data)) {
        if (!line) continue;
        let m: RegExpExecArray | null;
        if (fl === 'dpkg' && (m = RE_DPKG.exec(line))) {
          const [, t, verb, rest] = m;
          const ts = parseIso(t);
          const p = rest.split(' ');
          if (verb === 'install' || verb === 'upgrade' || verb === 'remove' || verb === 'purge') {
            const extra: LogRecord['fields'] = {};
            if (p[1] && p[1] !== '<none>') extra.old_version = p[1];
            if (p[2] && p[2] !== '<none>') extra.new_version = p[2];
            push(pkgRec(line, ts, verb, p[0], extra, 'dpkg'));
          } else {
            // status / configure / trigproc / startup lines: keep, but no event (very noisy).
            const fields: LogRecord['fields'] = { action: verb };
            if (verb === 'status') { fields.state = p[0]; fields.package = p[1]; if (p[2]) fields.version = p[2]; }
            else if (verb === 'configure' || verb === 'trigproc') { fields.package = p[0]; if (p[1]) fields.version = p[1]; }
            push({ i: i++, file: ctx.fileId, ts, app: 'dpkg', message: `${verb} ${rest}`, raw: line, fields });
          }
        } else if (fl === 'yum' && (m = RE_YUM.exec(line))) {
          const ts = years.stamp(MONTHS[m[1]] ?? 0, +m[2], +m[3], +m[4], +m[5]);
          push(pkgRec(line, ts, m[6], m[7].trim(), {}, 'yum'));
        } else if (fl === 'dnf' && (m = RE_DNF.exec(line))) {
          // dnf logs both halves of an upgrade: "Upgrade: new" and "Upgraded:"/"Cleanup: old". Keep the new half.
          if (m[3] === 'Cleanup' || m[3] === 'Upgraded' || m[3] === 'Downgraded') continue;
          push(pkgRec(line, parseIso(m[1]), m[3], m[4].trim(), { dnf_level: m[2] }, 'dnf'));
        } else {
          push({ i: i++, file: ctx.fileId, message: line, raw: line, fields: { unparsed: 1 } });
        }
      }
    }
    if (batch.length) emit(batch);
  },
};
