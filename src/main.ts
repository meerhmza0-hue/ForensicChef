import './ui/styles.css';
import { App } from './ui/app';
import { registryPlugin } from './plugins/registry';
import type { ArtifactPlugin } from './core/plugin';

/**
 * Registered parsers. To add a new artifact type (for example Amcache),
 * create src/plugins/<name>/index.ts implementing ArtifactPlugin and add it
 * here. The core and UI need no changes.
 */
const PLUGINS: ArtifactPlugin[] = [registryPlugin];

new App(document.getElementById('app')!, PLUGINS);
