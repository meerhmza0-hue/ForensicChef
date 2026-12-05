/**
 * Tiny DOM helpers. Text from evidence is only ever set through
 * textContent, never as HTML, so hive contents cannot inject markup.
 */
import { hasHidden, hiddenMarker, splitHidden } from '../core/hidden';

type Child = Node | string | null | undefined | false;

export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Record<string, string | boolean | ((e: Event) => void) | undefined> = {},
  ...children: (Child | Child[])[]
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === false) continue;
    if (typeof v === 'function') el.addEventListener(k.replace(/^on/, ''), v as EventListener);
    else if (v === true) el.setAttribute(k, '');
    else if (k === 'class') el.className = v;
    else el.setAttribute(k, v);
  }
  append(el, children);
  return el;
}

function append(el: Element, children: (Child | Child[])[]) {
  for (const c of children) {
    if (Array.isArray(c)) append(el, c);
    else if (c === null || c === undefined || c === false) continue;
    else el.append(typeof c === 'string' ? document.createTextNode(c) : c);
  }
}

export function clear(el: Element) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

const ICONS = {
  folder: ['M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z'],
  file: ['M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z', 'M14 3v6h6'],
  search: ['M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14z', 'M21 21l-5-5'],
  shield: ['M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z'],
  bookmark: ['M6 3h12v18l-6-4-6 4z'],
  chevron: ['M9 6l6 6-6 6'],
  trash: ['M4 7h16', 'M9 7V4h6v3', 'M6 7l1 13h10l1-13'],
  info: ['M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z', 'M12 11v6', 'M12 7.5v.5'],
  lock: ['M7 11V7a5 5 0 0 1 10 0v4', 'M5 11h14v10H5z'],
  sun: ['M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8z', 'M12 2v2', 'M12 20v2', 'M4.9 4.9l1.4 1.4', 'M17.7 17.7l1.4 1.4', 'M2 12h2', 'M20 12h2', 'M4.9 19.1l1.4-1.4', 'M17.7 6.3l1.4-1.4'],
  moon: ['M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z'],
  // Lens and bytes: a magnifying lens over rows of hex data.
  logo: ['M10 17a7 7 0 1 0 0-14 7 7 0 0 0 0 14z', 'M15 15l5.5 5.5', 'M6.5 7h2M11 7h2.5', 'M6.5 10h4M13 10h.5', 'M6.5 13h1.5M10.5 13h3'],
} satisfies Record<string, string[]>;

export type IconName = keyof typeof ICONS;

/** Inline SVG icon (stroke), built with DOM APIs. */
export function icon(name: IconName, size = 16): SVGSVGElement {
  const svg = pathIcon(ICONS[name], size);
  svg.classList.add(`icon-${name}`);
  return svg;
}

/** Stroked SVG from path data on a 24x24 grid. */
export function pathIcon(paths: string[], size = 16): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.8');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  svg.classList.add('icon');
  for (const d of paths) {
    const p = document.createElementNS(ns, 'path');
    p.setAttribute('d', d);
    svg.append(p);
  }
  return svg;
}

/**
 * Fill a `.busy` box with a step description and a progress bar. A missing
 * fraction shows a moving (indeterminate) bar. An empty message hides it.
 */
export function showProgress(box: HTMLElement, msg: string, fraction?: number): void {
  box.classList.toggle('hidden', !msg);
  if (!msg) return;
  let label = box.querySelector<HTMLElement>('.busy-msg');
  let bar = box.querySelector<HTMLElement>('.busy-bar');
  let pct = box.querySelector<HTMLElement>('.busy-pct');
  if (!label || !bar || !pct) {
    box.textContent = '';
    label = document.createElement('div');
    label.className = 'busy-msg';
    const row = document.createElement('div');
    row.className = 'busy-row';
    bar = document.createElement('div');
    bar.className = 'busy-bar';
    bar.setAttribute('role', 'progressbar');
    bar.append(document.createElement('i'));
    pct = document.createElement('span');
    pct.className = 'busy-pct';
    row.append(bar, pct);
    box.append(label, row);
  }
  label.textContent = msg;
  const fill = bar.firstElementChild as HTMLElement;
  if (fraction === undefined || !Number.isFinite(fraction)) {
    bar.classList.add('indeterminate');
    bar.removeAttribute('aria-valuenow');
    fill.style.width = '';
    pct.textContent = '';
  } else {
    const v = Math.round(Math.min(1, Math.max(0, fraction)) * 100);
    bar.classList.remove('indeterminate');
    bar.setAttribute('aria-valuenow', String(v));
    fill.style.width = `${v}%`;
    pct.textContent = `${v}%`;
  }
}

/**
 * Evidence text with hidden characters (bidi overrides, zero-width and odd spaces,
 * control characters) shown as visible "⟨U+202E⟩" markers. Only the display
 * changes; the evidence bytes and the hex pane are untouched.
 */
export function reveal(s: string): (string | HTMLElement)[] {
  if (!hasHidden(s)) return [s];
  return splitHidden(s).map((p) => (p.hidden ? h('span', { class: 'hidden-char', title: 'Hidden character in the evidence' }, hiddenMarker(p.text)) : p.text));
}
