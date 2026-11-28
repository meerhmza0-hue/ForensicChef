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

export function offlineBadge(): HTMLElement {
  const ok = networkBlocked();
  return h('span', { class: `badge ${ok ? 'ok' : 'warn'}`, title: ok ? 'The page policy blocks every network request' : 'Network policy missing' },
    icon('lock', 14), ok ? 'Offline · nothing leaves this computer' : 'Network policy missing');
}
