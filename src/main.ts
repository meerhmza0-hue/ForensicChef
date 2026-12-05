import './ui/styles.css';
import { Shell } from './ui/shell';
import { initTheme } from './ui/theme';
import { UPCOMING } from './ui/upcoming';
import { registryPlugin } from './plugins/registry';
import { srumPlugin } from './plugins/srum';
import { amcachePlugin } from './plugins/amcache';
import { ntfsPlugin } from './plugins/ntfs';
import { diskPlugin } from './plugins/disk';
import { prefetchPlugin } from './plugins/prefetch';
import { recycleBinPlugin } from './plugins/recyclebin';
import { lnkPlugin } from './plugins/lnk';
import { evtxPlugin } from './plugins/evtx';
import type { ArtifactPlugin } from './core/plugin';

/**
 * The MBR / GPT parser is switched off for now: its card is not on the home
 * page and #/mbr-gpt is not a route. All its code stays in the repo
 * (src/plugins/disk, src/ui/disk.ts). Set this to true to bring it back.
 */
const ENABLE_DISK = false;

/**
 * Registered parsers. To add a new artifact type (for example Amcache),
 * create src/plugins/<name>/index.ts implementing ArtifactPlugin (with its
 * route and home page card), add it here, and drop its entry from
 * src/ui/upcoming.ts. The core needs no changes.
 */
const PLUGINS: ArtifactPlugin[] = [registryPlugin, srumPlugin, amcachePlugin, ntfsPlugin, ...(ENABLE_DISK ? [diskPlugin] : []), prefetchPlugin, recycleBinPlugin, lnkPlugin, evtxPlugin];

initTheme();
new Shell(document.getElementById('app')!, PLUGINS, UPCOMING);
