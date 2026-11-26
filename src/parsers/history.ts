import type { LogRecord, ParserPlugin } from '../core/types';
import { headText, lines, textRatio } from '../core/text';
import { classifyCommand } from './commands';

/**
 * Shell history files:
 *   bash  ~/.bash_history  — one command per line; with HISTTIMEFORMAT, "#<epoch>" lines precede commands
 *   zsh   ~/.zsh_history   — EXTENDED_HISTORY ": <epoch>:<duration>;<command>", "\" continues a line
 *   fish  ~/.local/share/fish/fish_history — YAML-ish "- cmd: …" / "  when: <epoch>"
 * Commands are classified by attacker technique (reverse shell, history tampering, …).
 */
type Flavor = 'bash' | 'zsh' | 'fish';

const NAME = /(^|[/._])(bash|zsh|sh|ash|ksh|fish)?_?history$/i;
const RE_ZSH = /^: (\d{9,11}):(\d+);(.*)$/;
const RE_BASH_TS = /^#(\d{9,11})$/;

function flavor(sample: string[], fileName: string): Flavor | undefined {
  if (/fish/i.test(fileName) || sample.slice(0, 5).some((l) => /^- cmd: /.test(l))) return 'fish';
  if (/zsh/i.test(fileName) || sample.filter((l) => RE_ZSH.test(l)).length > sample.length / 2) return 'zsh';
  if (NAME.test(fileName) || sample.filter((l) => RE_BASH_TS.test(l)).length > sample.length / 3) return 'bash';
  return undefined;
}

// zsh "metafies" bytes >= 0x80 in the history file: 0x83 followed by (byte ^ 0x20).
function unmetafy(s: string): string {
  return s.includes('\u0083') ? s.replace(/\u0083(.)/g, (_, c: string) => String.fromCharCode(c.charCodeAt(0) ^ 32)) : s;
}

function mk(i: number, fileId: number, app: string, cmd: string, ts?: number, extra?: LogRecord['fields']): LogRecord {
  const fields: LogRecord['fields'] = { command: cmd, ...extra };
  const t = classifyCommand(cmd);
  if (t) { fields.event = 'cmd_' + t.id; fields.technique = t.id; }
  return { i, file: fileId, ts, app, message: cmd, raw: cmd, fields, level: t?.tone === 'bad' ? 'warning' : undefined };
}

export const historyParser: ParserPlugin = {
  id: 'history',
  name: 'Shell history (bash / zsh / fish)',
  detect(head, fileName) {
    if (textRatio(head) < 0.85) return 0;
    const f = flavor(headText(head).slice(0, 100), fileName);
    if (!f) return 0;
    // Plain bash history has no structure to recognise, so only claim it by file name.
    return NAME.test(fileName) || f !== 'bash' ? 1 : 0.6;
  },
  parse(data, ctx, emit) {
    const all = lines(data);
    const fl = flavor(headText(data).slice(0, 100), ctx.fileName) ?? 'bash';
    // .bash_history / .sh_history / .ksh_history … are all line-per-command.
    const app = fl === 'bash' ? (NAME.exec(ctx.fileName)?.[2]?.toLowerCase() ?? 'bash') : fl;
    let batch: LogRecord[] = [];
    let i = 0;
    const push = (r: LogRecord) => { batch.push(r); if (batch.length >= 5000) { emit(batch); batch = []; } };

    if (fl === 'fish') {
      let cur: { cmd: string; when?: number; paths: string[] } | undefined;
      const flush = () => { if (cur) push(mk(i++, ctx.fileId, app, cur.cmd, cur.when, cur.paths.length ? { paths: cur.paths.join(' ') } : undefined)); cur = undefined; };
      let inPaths = false;
      for (const line of all) {
        let m: RegExpExecArray | null;
        if ((m = /^- cmd: (.*)$/.exec(line))) { flush(); cur = { cmd: m[1].replace(/\\n/g, '\n').replace(/\\\\/g, '\\'), paths: [] }; inPaths = false; }
        else if (cur && (m = /^\s+when: (\d+)/.exec(line))) cur.when = +m[1] * 1000;
        else if (cur && /^\s+paths:/.test(line)) inPaths = true;
        else if (cur && inPaths && (m = /^\s+- (.*)$/.exec(line))) cur.paths.push(m[1]);
      }
      flush();
    } else if (fl === 'zsh') {
      let pending: { cmd: string; ts?: number; dur?: number } | undefined;
      const flush = () => { if (pending) push(mk(i++, ctx.fileId, app, pending.cmd, pending.ts, pending.dur !== undefined ? { duration_s: pending.dur } : undefined)); pending = undefined; };
      for (const raw of all) {
        const line = unmetafy(raw);
        if (pending && pending.cmd.endsWith('\\')) { pending.cmd = pending.cmd.slice(0, -1) + '\n' + line; continue; }
        const m = RE_ZSH.exec(line);
        flush();
        if (m) pending = { cmd: m[3], ts: +m[1] * 1000, dur: +m[2] };
        else if (line) pending = { cmd: line };
      }
      flush();
    } else {
      let ts: number | undefined;
      for (const line of all) {
        const m = RE_BASH_TS.exec(line);
        if (m) { ts = +m[1] * 1000; continue; }
        if (!line.trim()) continue;
        push(mk(i++, ctx.fileId, app, line, ts));
        ts = undefined;
      }
    }
    if (batch.length) emit(batch);
  },
};
