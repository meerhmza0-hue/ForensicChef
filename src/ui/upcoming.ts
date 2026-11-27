import type { ToolCard } from '../core/plugin';

/**
 * Parsers planned but not built yet. They show on the home page as
 * "Coming soon" cards. When one is built, remove it here and register its
 * plugin in main.ts; the plugin's own card takes its place.
 */
export const UPCOMING: ToolCard[] = [
  {
    title: 'Amcache',
    summary: 'Programs, files and drivers recorded in Amcache.hve, with hashes and first-seen times.',
    icon: ['M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3z', 'M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6', 'M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3'],
    tone: 'amber',
    accepts: ['Amcache.hve'],
  },
  {
    title: 'Prefetch',
    summary: 'Run counts, last run times and files loaded, from .pf files.',
    icon: ['M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z', 'M12 7v5l3 3'],
    tone: 'teal',
    accepts: ['*.pf'],
  },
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
  {
    title: 'SRUM',
    summary: 'App and network usage per user from SRUDB.dat.',
    icon: ['M4 20V10', 'M10 20V4', 'M16 20v-7', 'M22 20H2'],
    tone: 'green',
    accepts: ['SRUDB.dat'],
  },
  {
    title: '$MFT',
    summary: 'File records, timestamps and deleted entries from the NTFS master file table.',
    icon: ['M14 3H6v18h12V7z', 'M14 3v4h4', 'M9 13h6', 'M9 17h6'],
    tone: 'gray',
    accepts: ['$MFT'],
  },
  {
    title: 'Recycle Bin',
    summary: 'Original paths, sizes and delete times from $I files.',
    icon: ['M4 7h16', 'M9 7V4h6v3', 'M6 7l1 13h10l1-13'],
    tone: 'orange',
    accepts: ['$I*'],
  },
];
