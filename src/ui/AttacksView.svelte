<script lang="ts">
  import type { LogRecord } from '../core/types';
  import { bruteForce, fmtTime } from '../views/analysis';
  import { store } from './store.svelte';

  let { recs }: { recs: LogRecord[] } = $props();
  let minFailures = $state(1);
  const attackers = $derived(bruteForce(recs));
  const LIMIT = 500;
  const matching = $derived(attackers.filter((a) => a.failures >= minFailures));
  const shown = $derived(matching.slice(0, LIMIT));
  const compromised = $derived(attackers.filter((a) => a.successes.length));
  const totalFailures = $derived(attackers.reduce((s, a) => s + a.failures, 0));
  const topUsers = (m: Map<string, number>) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6);
</script>

<div class="page">
  <div class="kpis">
    <div class="card kpi"><span class="muted">Failed auth attempts</span><strong>{totalFailures.toLocaleString()}</strong></div>
    <div class="card kpi"><span class="muted">Source IPs</span><strong>{attackers.length.toLocaleString()}</strong></div>
    <div class="card kpi" class:alarm={compromised.length}><span class="muted">IPs that failed, then succeeded</span><strong>{compromised.length}</strong></div>
  </div>

  {#if compromised.length}
    <div class="card alert">
      <h3>⚠ Successful login after failures</h3>
      <table class="data">
        <thead><tr><th>Source IP</th><th class="num">Failures</th><th>Logged in as</th><th>Method</th><th>When</th></tr></thead>
        <tbody>
          {#each compromised as a}
            {#each a.successes as s}
              <tr><td><button class="link mono" onclick={() => store.pivot(`ip:=${a.ip}`)}>{a.ip}</button></td><td class="num">{a.failures}</td>
                <td class="mono">{s.user}</td><td>{s.method}</td><td class="mono">{fmtTime(s.ts)}</td></tr>
            {/each}
          {/each}
        </tbody>
      </table>
    </div>
  {/if}

  <div class="card">
    <h3 class="row-h">Failed authentication by source
      <label class="muted small">min failures <input type="number" min="1" bind:value={minFailures} /></label>
    </h3>
    {#if shown.length}
      <div class="scroll">
        <table class="data">
          <thead><tr><th>Source IP</th><th class="num">Failures</th><th class="num">Peak / min</th><th>Usernames tried</th><th>First seen</th><th>Last seen</th></tr></thead>
          <tbody>
            {#each shown as a (a.ip)}
              <tr>
                <td><button class="link mono" onclick={() => store.pivot(`ip:=${a.ip}`)}>{a.ip}</button>
                  {#if a.successes.length}<span class="flag" title="Later logged in successfully">succeeded</span>{/if}</td>
                <td class="num">{a.failures.toLocaleString()}</td>
                <td class="num">{a.peakPerMin}</td>
                <td class="mono users">{#each topUsers(a.users) as [u, n], k}{k ? ', ' : ''}{u}<span class="muted">×{n}</span>{/each}{a.users.size > 6 ? ` +${a.users.size - 6}` : ''}</td>
                <td class="mono">{fmtTime(a.first)}</td>
                <td class="mono">{fmtTime(a.last)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      {#if matching.length > LIMIT}<div class="more muted">Showing the top {LIMIT} of {matching.length.toLocaleString()} source IPs. Raise "min failures" or use the Records view to dig into the rest.</div>{/if}
    {:else}
      <div class="empty">No failed SSH / PAM / btmp authentication events in the loaded files.</div>
    {/if}
  </div>
</div>

<style>
  .page { overflow: auto; padding: 16px; display: flex; flex-direction: column; gap: 14px; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; }
  .kpi { padding: 12px 14px; display: flex; flex-direction: column; gap: 2px; }
  .kpi strong { font-size: 22px; font-variant-numeric: tabular-nums; }
  .kpi.alarm strong { color: var(--bad); }
  .alert { border-color: var(--bad); }
  .alert h3 { color: var(--bad); background: var(--bad-soft); border-radius: 10px 10px 0 0; }
  .row-h { display: flex; justify-content: space-between; align-items: center; }
  .row-h input { width: 64px; padding: 2px 6px; margin-left: 6px; }
  .small { font-size: 12px; font-weight: 400; }
  .scroll { overflow: auto; }
  .more { padding: 10px 14px; font-size: 12px; }
  .users { max-width: 380px; }
  .flag { margin-left: 6px; font-size: 10px; padding: 0 6px; border-radius: 999px; background: var(--bad-soft); color: var(--bad); }
</style>
