<script lang="ts">
  import type { LogRecord } from '../core/types';
  import { fmtDuration, fmtTime, sessions } from '../views/analysis';
  import { store } from './store.svelte';

  let { recs }: { recs: LogRecord[] } = $props();
  const wt = $derived(sessions(recs));
  const sshLogins = $derived(recs.filter((r) => r.fields.event === 'ssh_accepted').reverse());
</script>

<div class="page">
  <div class="card">
    <h3>Login sessions <span class="muted">(from wtmp, like <code>last</code>)</span></h3>
    {#if wt.sessions.length}
      <div class="scroll"><table class="data">
        <thead><tr><th>User</th><th>Terminal</th><th>From</th><th>Login</th><th>Logout</th><th class="num">Duration</th></tr></thead>
        <tbody>
          {#each wt.sessions as s}
            <tr>
              <td><button class="link mono" onclick={() => store.pivot(`user:=${s.user}`)}>{s.user}</button></td>
              <td class="mono">{s.line}</td>
              <td class="mono">{#if s.from}<button class="link mono" onclick={() => store.pivot(`ip:=${s.from}`)}>{s.from}</button>{/if}</td>
              <td class="mono">{fmtTime(s.start)}</td>
              <td class="mono">{#if s.end}{s.endKind === 'logout' ? fmtTime(s.end) : s.endKind}{:else}<span class="live">{s.endKind}</span>{/if}</td>
              <td class="num mono">{s.end ? fmtDuration(s.end - s.start) : ''}</td>
            </tr>
          {/each}
        </tbody>
      </table></div>
    {:else}<div class="empty">Load a <code>wtmp</code> file to reconstruct login sessions.</div>{/if}
  </div>

  <div class="card">
    <h3>Boots &amp; shutdowns</h3>
    {#if wt.boots.length}
      <table class="data">
        <thead><tr><th>Event</th><th>Time</th><th>Kernel</th></tr></thead>
        <tbody>
          {#each wt.boots as b}<tr><td>{b.fields.event === 'boot' ? 'system boot' : 'shutdown'}</td><td class="mono">{fmtTime(b.ts)}</td><td class="mono">{b.fields.remote_host ?? ''}</td></tr>{/each}
        </tbody>
      </table>
    {:else}<div class="empty">No boot records (these come from wtmp).</div>{/if}
  </div>

  <div class="card">
    <h3>Accepted SSH logins <span class="muted">(from auth.log / secure)</span></h3>
    {#if sshLogins.length}
      <div class="scroll"><table class="data">
        <thead><tr><th>Time</th><th>User</th><th>Source IP</th><th>Method</th><th>Host</th></tr></thead>
        <tbody>
          {#each sshLogins as r}
            <tr>
              <td class="mono">{fmtTime(r.ts)}</td>
              <td><button class="link mono" onclick={() => store.pivot(`user:=${r.fields.user}`)}>{r.fields.user}</button></td>
              <td><button class="link mono" onclick={() => store.pivot(`ip:=${r.fields.src_ip}`)}>{r.fields.src_ip}</button></td>
              <td>{r.fields.method}</td><td>{r.host ?? ''}</td>
            </tr>
          {/each}
        </tbody>
      </table></div>
    {:else}<div class="empty">No accepted SSH logins in the loaded files.</div>{/if}
  </div>
</div>

<style>
  .page { overflow: auto; padding: 16px; display: flex; flex-direction: column; gap: 14px; }
  .scroll { overflow: auto; max-height: 480px; }
  .live { color: var(--good); }
  h3 .muted { font-weight: 400; }
</style>
