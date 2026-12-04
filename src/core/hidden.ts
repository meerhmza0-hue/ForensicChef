/**
 * Characters that are invisible, look like a space, or change text direction.
 * Malware has hidden key and value names with them (e.g. U+202E right-to-left
 * override, U+00A0 no-break space; Windows Registry Forensics, ch. 1 and 3).
 * Tab, line feed and carriage return are left alone.
 */
const HIDDEN = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00A0\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u2000-\u200F\u2028-\u202F\u205F-\u206F\u3000\u3164\uFEFF\uFFA0\uFFF9-\uFFFB]/g;

export function hasHidden(s: string): boolean {
  HIDDEN.lastIndex = 0;
  return HIDDEN.test(s);
}

/** The marker shown in place of a hidden character, e.g. "⟨U+202E⟩". */
export function hiddenMarker(ch: string): string {
  return `⟨U+${ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}⟩`;
}

/** Split text into plain runs and single hidden characters, in order. */
export function splitHidden(s: string): { text: string; hidden: boolean }[] {
  const out: { text: string; hidden: boolean }[] = [];
  let last = 0;
  HIDDEN.lastIndex = 0;
  for (let m = HIDDEN.exec(s); m; m = HIDDEN.exec(s)) {
    if (m.index > last) out.push({ text: s.slice(last, m.index), hidden: false });
    out.push({ text: m[0], hidden: true });
    last = m.index + 1;
  }
  if (last < s.length) out.push({ text: s.slice(last), hidden: false });
  return out;
}

/** Text with each hidden character replaced by its marker. */
export function revealText(s: string): string {
  return splitHidden(s).map((p) => (p.hidden ? hiddenMarker(p.text) : p.text)).join('');
}
