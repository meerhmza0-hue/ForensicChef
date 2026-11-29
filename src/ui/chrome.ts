import { h, icon } from './dom';

/** Pieces shared by the home page and tool pages. */

export function brandLink(): HTMLAnchorElement {
  return h('a', { href: '#/', class: 'brand', 'aria-label': 'ForensicChef, all tools' }, icon('logo', 24), h('span', {}, 'Forensic', h('b', {}, 'Chef')));
}

/** True when the page's Content Security Policy blocks network requests. */
export function networkBlocked(): boolean {
  const csp = document.querySelector('meta[http-equiv="Content-Security-Policy"]')?.getAttribute('content') || '';
  return /connect-src 'none'/.test(csp);
}

/** Shown only when the page's network block is missing; nothing is shown when it works. */
export function offlineBadge(): HTMLElement | null {
  if (networkBlocked()) return null;
  return h('span', { class: 'badge warn', title: 'The page policy that blocks network requests is missing' }, icon('lock', 14), 'Network policy missing');
}
