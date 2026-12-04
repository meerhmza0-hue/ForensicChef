import type { ArtifactPlugin, ToolCard } from '../core/plugin';
import { clear } from './dom';
import { App } from './app';
import { SrumApp } from './srum';
import { AmcacheApp } from './amcache';
import { NtfsApp } from './ntfs';
import { PrefetchApp } from './prefetch';
import { DiskApp } from './disk';
import { RecycleBinApp } from './recyclebin';
import { EvtxApp } from './evtx';
import { LnkApp } from './lnk';
import { renderHome } from './home';

/**
 * Site shell: hash routes so the single offline file needs no server.
 *   #/          home page with the tool grid
 *   #/<route>   a tool page (one plugin)
 * Leaving a tool with evidence loaded asks first, then drops the evidence
 * from memory.
 */
export class Shell {
  private app?: App | SrumApp | AmcacheApp | NtfsApp | PrefetchApp | DiskApp | RecycleBinApp | LnkApp | EvtxApp;
  private appRoute?: string;
  private route = '';
  private reverting = false;

  constructor(private root: HTMLElement, private plugins: ArtifactPlugin[], private upcoming: ToolCard[]) {
    window.addEventListener('hashchange', () => this.onHash());
    // Outside a tool page, stop the browser from opening dropped files.
    window.addEventListener('dragover', (e) => { if (!this.app) e.preventDefault(); });
    window.addEventListener('drop', (e) => { if (!this.app) e.preventDefault(); });
    this.onHash();
  }

  private parse(): string {
    return location.hash.replace(/^#\/?/, '').split(/[/?]/)[0].toLowerCase();
  }

  private onHash() {
    if (this.reverting) { this.reverting = false; return; }
    const next = this.parse();
    const plugin = this.plugins.find((p) => p.route === next);
    const target = plugin ? next : '';
    if (this.app && this.appRoute !== target && this.app.hasEvidence()) {
      if (!confirm('Leave this tool? The evidence you loaded will be cleared from memory. The files themselves are not touched.')) {
        this.reverting = true;
        location.hash = `#/${this.appRoute}`;
        return;
      }
    }
    if (!plugin && next) history.replaceState(null, '', '#/');
    if (target === this.route && this.root.childElementCount) return;
    this.route = target;
    this.render(plugin);
  }

  private render(plugin?: ArtifactPlugin) {
    this.app?.destroy();
    this.app = undefined;
    this.appRoute = undefined;
    clear(this.root);
    if (plugin) {
      this.app = plugin.layout === 'by-app' ? new SrumApp(this.root, plugin) : plugin.layout === 'dashboard' ? new AmcacheApp(this.root, plugin) : plugin.layout === 'ntfs' ? new NtfsApp(this.root, plugin) : plugin.layout === 'disk' ? new DiskApp(this.root, plugin) : plugin.layout === 'prefetch' ? new PrefetchApp(this.root, plugin) : plugin.layout === 'recyclebin' ? new RecycleBinApp(this.root, plugin) : plugin.layout === 'lnk' ? new LnkApp(this.root, plugin) : plugin.layout === 'evtx' ? new EvtxApp(this.root, plugin) : new App(this.root, plugin);
      this.appRoute = plugin.route;
      document.title = `${plugin.card.title} · ForensicChef`;
    } else {
      this.root.append(renderHome(this.plugins, this.upcoming));
      document.title = 'ForensicChef';
    }
    window.scrollTo(0, 0);
  }
}
