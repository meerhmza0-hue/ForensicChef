<script lang="ts">
  import type { LogRecord } from '../core/types';
  import { compileFilter } from '../views/filter';
  import { fmtTime, toCSV, toNDJSON } from '../views/analysis';
  import { exportTime } from '../core/time';
  import { download, store } from './store.svelte';
  import VirtualList from './VirtualList.svelte';
  import EventBadge from './EventBadge.svelte';

  let { recs }: { recs: LogRecord[] } = $props();

  let draft = $state(store.query);
  let selected = $state<LogRecord | null>(null);
  let timer: ReturnType<typeof setTimeout>;
  let qInput: HTMLInputElement;

  // Keep the input in sync when another view pivots here.
  $effect(() => { draft = store.query; });

  function onInput() {
    clearTimeout(timer);
    timer = setTimeout(() => (store.query = draft), 150);
  }

  const compiled = $derived(compileFilter(store.query));
  const rows = $derived(compiled.empty ? recs : recs.filter(compiled.pred));
  const fileNames = $derived(new Map(store.files.map((f) => [f.id, f.name])));

  function addTerm(term: string) {
    const q = store.query.trim();
    store.query = q ? `${q} ${term}` : term;
  }
  const quote = (v: string | number) => (/\s/.test(String(v)) ? `"${v}"` : String(v));

  const EXAMPLES = ['event:ssh_failed', 'app:sudo', 'user:=root', '-app:CRON', '/Accepted (password|publickey)/'];
</script>

<svelte:window onkeydown={(e) => { if (e.key === '/' && document.activeElement?.tagName !== 'INPUT') { e.preventDefault(); qInput?.focus(); } }} />

<div class="bar">
  <input bind:this={qInput} class="q mono" placeholder="Filter…  e.g.  event:ssh_failed ip:203.0.113  -user:root  /regex/   (press / to focus)"
    bind:value={draft} oninput={onInput} spellcheck="false" aria-label="Filter query" />
  {#if store.query}<button onclick={() => { draft = ''; store.query = ''; }}>Clear</button>{/if}
  <span class="count muted">{rows.length.toLocaleString()} / {recs.length.toLocaleString()}</span>
  <button onclick={() => download('forensicchef-export.csv', toCSV(rows), 'text/csv')}>CSV</button>
  <button onclick={() => download('forensicchef-export.ndjson', toNDJSON(rows), 'application/x-ndjson')}>NDJSON</button>
</div>
{#if compiled.error}<div class="qerr">Invalid filter: {compiled.error}</div>{/if}
{#if !store.query}
  <div class="examples muted">Try: {#each EXAMPLES as ex}<button class="link mono" onclick={() => { store.query = ex; }}>{ex}</button>{/each}</div>
{/if}

<div class="table">
  <div class="thead row">
    <span>Time (UTC)</span><span>Host</span><span>Program</span><span>Event</span><span>Message</span>
  </div>
  <div class="tbody">
    {#if rows.length}
      <VirtualList items={rows}>
        {#snippet row(r: LogRecord, idx: number)}
          <button class="row" class:alt={idx % 2 === 1} class:sel={selected === r} class:unparsed={r.fields.unparsed} onclick={() => (selected = r)}>
            <span class="mono">{fmtTime(r.ts)}</span>
            <span class="trunc">{r.host ?? ''}</span>
            <span class="trunc">{r.app ?? ''}{r.pid !== undefined ? `[${r.pid}]` : ''}</span>
            <span>{#if r.fields.event}<EventBadge event={String(r.fields.event)} />{/if}</span>
            <span class="trunc mono msg">{r.message}</span>
          </button>
        {/snippet}
      </VirtualList>
    {:else}
      <div class="empty">No records match this filter.</div>
    {/if}
  </div>
</div>

{#if selected}
  {@const s = selected}
  <div class="detail">
    <div class="dhead">
      <strong>Record #{s.i + 1}</strong>
      <span class="muted">{fileNames.get(s.file)}</span>
      <button class="link" style="margin-left:auto" onclick={() => (selected = null)}>Close</button>
    </div>
    <pre class="mono raw">{s.raw}</pre>
    <div class="fields">
      {#each [['time', exportTime(s.ts) ?? undefined], ['host', s.host], ['app', s.app], ['pid', s.pid], ['level', s.level], ...Object.entries(s.fields)] as [k, v]}
        {#if v !== undefined && v !== '' && k !== 'time'}
          <button class="chip" title="Add {k}:{v} to filter (shift-click to exclude)" onclick={(e) => addTerm(`${e.shiftKey ? '-' : ''}${k}:=${quote(v)}`)}>
            <span class="muted">{k}</span> <span class="mono">{v}</span>
          </button>
        {:else if k === 'time' && v}
          <span class="chip static"><span class="muted">time</span> <span class="mono">{v}</span></span>
        {/if}
      {/each}
    </div>
  </div>
{/if}

<style>
  .bar { display: flex; gap: 8px; align-items: center; padding: 10px 12px; border-bottom: 1px solid var(--border); background: var(--panel); }
  .q { flex: 1; min-width: 0; padding: 7px 10px; }
  .count { font-variant-numeric: tabular-nums; white-space: nowrap; font-size: 12px; }
  .qerr { color: var(--bad); padding: 4px 12px; background: var(--bad-soft); font-size: 12px; }
  .examples { padding: 6px 12px; font-size: 12px; display: flex; gap: 12px; flex-wrap: wrap; border-bottom: 1px solid var(--border); }
  .table { flex: 1; display: flex; flex-direction: column; min-height: 0; background: var(--panel); }
  .tbody { flex: 1; min-height: 0; }
  .row { display: grid; grid-template-columns: 150px 110px 150px 170px 1fr; gap: 10px; align-items: center; height: 24px; padding: 0 12px; width: 100%;
    border: none; border-radius: 0; background: none; text-align: left; font-size: 12px; }
  .row.alt { background: var(--row-alt); }
  .row:hover { background: var(--panel-2); }
  .row.sel { background: var(--sel); }
  .row.unparsed .msg { color: var(--muted); font-style: italic; }
  .thead { color: var(--muted); font-weight: 600; border-bottom: 1px solid var(--border); height: 30px; }
  .trunc { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .detail { border-top: 2px solid var(--border); background: var(--panel); max-height: 40%; overflow: auto; padding: 10px 14px; }
  .dhead { display: flex; gap: 10px; align-items: baseline; margin-bottom: 6px; }
  .raw { margin: 0 0 8px; padding: 8px 10px; background: var(--panel-2); border-radius: 6px; white-space: pre-wrap; word-break: break-all; }
  .fields { display: flex; flex-wrap: wrap; gap: 6px; }
  .chip { padding: 2px 8px; border-radius: 6px; font-size: 12px; background: var(--panel-2); border: 1px solid var(--border); }
  .chip.static { cursor: default; }
  @media (max-width: 760px) {
    .row { grid-template-columns: 130px 1fr; }
    .row > :nth-child(2), .row > :nth-child(3), .row > :nth-child(4) { display: none; }
    .bar { flex-wrap: wrap; }
  }
</style>
