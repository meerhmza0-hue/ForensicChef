import { h, icon } from './dom';

/**
 * Dark / light theme. Dark is the default. The choice is remembered in this
 * browser only (localStorage), and the page still works if storage is blocked.
 */
export type Theme = 'dark' | 'light';
const KEY = 'forensicchef.theme';

export function currentTheme(): Theme {
  return document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
}

export function initTheme() {
  let saved: string | null = null;
  try { saved = localStorage.getItem(KEY); } catch { /* storage blocked */ }
  applyTheme(saved === 'light' ? 'light' : 'dark');
}

function applyTheme(t: Theme) {
  document.documentElement.dataset.theme = t;
  document.documentElement.style.colorScheme = t;
  for (const b of document.querySelectorAll<HTMLButtonElement>('.theme-toggle')) syncButton(b);
}

export function setTheme(t: Theme) {
  applyTheme(t);
  try { localStorage.setItem(KEY, t); } catch { /* storage blocked */ }
}

function syncButton(b: HTMLButtonElement) {
  const dark = currentTheme() === 'dark';
  b.replaceChildren(icon(dark ? 'sun' : 'moon'), h('span', { class: 'theme-label' }, dark ? 'Light mode' : 'Dark mode'));
  b.setAttribute('aria-label', dark ? 'Switch to light mode' : 'Switch to dark mode');
  b.title = b.getAttribute('aria-label')!;
}

/** A button that flips between dark and light mode. */
export function themeToggle(): HTMLButtonElement {
  const b = h('button', { type: 'button', class: 'btn theme-toggle', onclick: () => setTheme(currentTheme() === 'dark' ? 'light' : 'dark') });
  syncButton(b);
  return b;
}
