import type { ArtifactPlugin, ToolCard } from '../core/plugin';
import { h, pathIcon } from './dom';
import { brandLink, offlineBadge } from './chrome';
import { themeToggle } from './theme';

/** The home page: a grid of tool cards, one per parser. */
export function renderHome(plugins: ArtifactPlugin[], upcoming: ToolCard[]): HTMLElement {
  const card = (c: ToolCard, href?: string) => {
    const inner = [
      h('div', { class: 'card-top' },
        h('span', { class: 'card-icon' }, pathIcon(c.icon, 24)),
        href ? h('span', { class: 'pill ready' }, 'Ready') : h('span', { class: 'pill soon' }, 'Coming soon')),
      h('h2', {}, c.title),
      h('p', {}, c.summary),
      h('div', { class: 'chips' }, c.accepts.map((a) => h('span', { class: 'chip' }, a))),
    ];
    return href
      ? h('a', { class: `card tone-${c.tone}`, href }, inner)
      : h('div', { class: `card soon tone-${c.tone}`, 'aria-disabled': 'true' }, inner);
  };

  return h('div', { class: 'home' },
    h('header', { class: 'site-head' },
      h('div', { class: 'wrap' },
        brandLink(),
        h('nav', { 'aria-label': 'Main' }, h('a', { href: '#/', 'aria-current': 'page' }, 'All tools'),
          plugins.map((p) => h('a', { href: `#/${p.route}` }, p.card.title))),
        h('div', { class: 'grow' }),
        offlineBadge(),
        themeToggle())),
    h('main', {},
      h('section', { class: 'hero wrap' },
        h('h1', {}, 'Read Windows artifacts right in your browser'),
        h('p', {}, 'Pick a parser, drop in your evidence and browse the results. Files are opened read-only and are never uploaded.')),
      h('section', { class: 'grid wrap', 'aria-label': 'Tools' },
        plugins.map((p) => card(p.card, `#/${p.route}`)),
        upcoming.map((c) => card(c)))),
    h('footer', { class: 'site-foot' },
      h('div', { class: 'wrap' },
        h('span', {}, 'ForensicChef runs entirely in this page. No server, no uploads.'),
        h('div', { class: 'grow' }),
        h('span', {}, 'Evidence is opened read-only and hashed on load (SHA-256).'))));
}
