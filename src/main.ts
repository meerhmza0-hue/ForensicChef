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
 * Registered parsers. To add a new artifact type (for example Amcache),
 * create src/plugins/<name>/index.ts implementing ArtifactPlugin (with its
 * route and home page card), add it here, and drop its entry from
 * src/ui/upcoming.ts. The core needs no changes.
 */
const PLUGINS: ArtifactPlugin[] = [registryPlugin, srumPlugin, amcachePlugin, ntfsPlugin, diskPlugin, prefetchPlugin, recycleBinPlugin, lnkPlugin, evtxPlugin];

initTheme();
new Shell(document.getElementById('app')!, PLUGINS, UPCOMING);
