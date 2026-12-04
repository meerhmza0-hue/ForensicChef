import type { ToolCard } from '../core/plugin';

/**
 * Parsers planned but not built yet. They show on the home page as
 * "Coming soon" cards. When one is built, remove it here and register its
 * plugin in main.ts; the plugin's own card takes its place.
 */
export const UPCOMING: ToolCard[] = [
  {
    title: 'Event logs',
    summary: 'Read .evtx files and filter by event ID, channel and time.',
    icon: ['M8 6h12', 'M8 12h12', 'M8 18h12', 'M4 6h.01', 'M4 12h.01', 'M4 18h.01'],
    tone: 'purple',
    accepts: ['*.evtx'],
  },
  {
    title: 'LNK and Jump Lists',
    summary: 'Target paths, volume details and times from shortcut files.',
    icon: ['M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1', 'M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1'],
    tone: 'red',
    accepts: ['*.lnk', '*.automaticDestinations-ms'],
  },
];
