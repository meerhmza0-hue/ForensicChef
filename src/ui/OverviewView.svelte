<script lang="ts">
  import type { LogRecord } from '../core/types';
  import { fmtTime, stats } from '../views/analysis';
  import { EVENT_INFO } from '../parsers/security';
  import { store } from './store.svelte';
  import { timeTerm } from '../views/filter';

  let { recs }: { recs: LogRecord[] } = $props();
  const s = $derived(stats(recs));
  const maxBar = $derived(Math.max(1, ...s.timeline.counts));
  let hover = $state<number | null>(null);

  function pivotBucket(k: number) {
    const from = s.timeline.start + k * s.timeline.size;
    // Round outward to whole seconds so the slice never drops boundary records.
    const a = Math.floor(from / 1000) * 1000, b = Math.ceil((from + s.timeline.size) / 1000) * 1000;
    store.pivot(`after:${timeTerm(a)} before:${timeTerm(b)}`);
  }
  const lists = $derived([
    { title: 'Programs', key: 'app', rows: s.byApp },
    { title: 'Hosts', key: 'host', rows: s.byHost },
    { title: 'Severity', key: 'level', rows: s.byLevel },
  ]);
</script>

<div class="page">
  <div class="kpis">
    <div class="card kpi"><span class="muted">Records</span><strong>{s.total.toLocaleString()}</strong></div>
    <div class="card kpi"><span class="muted">Files</span><strong>{store.files.length - store.hiddenFiles.length}</strong></div>
    <div class="card kpi"><span class="muted">First event</span><strong class="mono t">{fmtTime(s.first) || '—'}</strong></div>
    <div class="card kpi"><span class="muted">Last event</span><strong class="mono t">{fmtTime(s.last) || '—'}</strong></div>
  </div>

  {#if s.first !== undefined}
    <div class="card">
      <h3>Activity over time <span class="muted">· click a bar to open that slice</span> <span class="muted">{hover !== null ? `· ${fmtTime(s.timeline.start + hover * s.timeline.size)} — ${s.timeline.counts[hover].toLocaleString()} records` : ''}</span></h3>
      <div class="chart" role="img" aria-label="Record volume over time">
        {#each s.timeline.counts as c, k}
          <button class="bar" style="height:{Math.max(c ? 2 : 0, (c / maxBar) * 100)}%" aria-label="{fmtTime(s.timeline.start + k * s.timeline.size)}: {c} records"
            onmouseenter={() => (hover = k)} onmouseleave={() => (hover = null)} onclick={() => pivotBucket(k)}></button>
        {/each}
      </div>
      <div class="axis muted mono"><span>{fmtTime(s.first)}</span><span>{fmtTime(s.last)}</span></div>
    </div>
  {/if}

  <div class="grid">
    <div class="card">
      <h3>Security events</h3>
      {#if s.byEvent.length}
        <table class="data"><tbody>
          {#each s.byEvent as [ev, n]}
            <tr><td><button class="link" onclick={() => store.pivot(`event:=${ev}`)}>{EVENT_INFO[ev]?.label ?? ev}</button></td>
              <td class="num">{n.toLocaleString()}</td></tr>
          {/each}
        </tbody></table>
      {:else}<div class="empty">No security events recognised.</div>{/if}
    </div>
    {#each lists as l}
      <div class="card">
        <h3>{l.title}</h3>
        {#if l.rows.length}
          <table class="data"><tbody>
            {#each l.rows as [k, n]}
              <tr><td><button class="link mono" onclick={() => store.pivot(`${l.key}:=${k}`)}>{k}</button></td>
                <td class="num">{n.toLocaleString()}</td>
                <td class="meter"><span style="width:{(n / l.rows[0][1]) * 100}%"></span></td></tr>
            {/each}
          </tbody></table>
        {:else}<div class="empty">—</div>{/if}
      </div>
    {/each}
  </div>
</div>

<style>
  .page { overflow: auto; padding: 16px; display: flex; flex-direction: column; gap: 14px; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }
  .kpi { padding: 12px 14px; display: flex; flex-direction: column; gap: 2px; }
  .kpi strong { font-size: 22px; font-variant-numeric: tabular-nums; }
  .kpi strong.t { font-size: 14px; padding-top: 6px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 14px; align-items: start; }
  .chart { display: flex; align-items: flex-end; gap: 2px; height: 120px; padding: 12px 14px 0; }
  .bar { flex: 1; padding: 0; border: none; border-radius: 2px 2px 0 0; background: var(--accent); min-width: 2px; }
  .bar:hover { background: var(--text); }
  .axis { display: flex; justify-content: space-between; padding: 4px 14px 10px; font-size: 11px; }
  .meter { width: 35%; }
  .meter span { display: block; height: 6px; border-radius: 3px; background: var(--accent); opacity: 0.6; }
  h3 .muted { font-weight: 400; }
</style>
