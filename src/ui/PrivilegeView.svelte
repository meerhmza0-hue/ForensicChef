<script lang="ts">
  import type { LogRecord } from '../core/types';
  import { fmtTime } from '../views/analysis';
  import { store } from './store.svelte';
  import EventBadge from './EventBadge.svelte';

  let { recs }: { recs: LogRecord[] } = $props();
  const PRIV = new Set(['sudo_command', 'sudo_failed', 'sudo_denied', 'su_session']);
  const ACCT = new Set(['user_created', 'user_deleted', 'group_created', 'group_deleted', 'group_member_added', 'password_changed',
    'account_modified', 'role_changed', 'uid0_account', 'gid0_group', 'empty_password', 'passwd_hash_inline']);
  const priv = $derived(recs.filter((r) => PRIV.has(String(r.fields.event))).reverse());
  const acct = $derived(recs.filter((r) => ACCT.has(String(r.fields.event))).reverse());
  const byUser = $derived.by(() => {
    const m = new Map<string, { ok: number; bad: number }>();
    for (const r of priv) {
      const u = String(r.fields.user ?? '?');
      const e = m.get(u) ?? { ok: 0, bad: 0 };
      if (r.fields.event === 'sudo_command' || r.fields.event === 'su_session') e.ok++; else e.bad++;
      m.set(u, e);
    }
    return [...m.entries()].sort((a, b) => b[1].ok + b[1].bad - (a[1].ok + a[1].bad));
  });
</script>

<div class="page">
  <div class="grid">
    <div class="card">
      <h3>Privilege use by user</h3>
      {#if byUser.length}
        <table class="data">
          <thead><tr><th>User</th><th class="num">Elevations</th><th class="num">Failed / denied</th></tr></thead>
          <tbody>{#each byUser as [u, c]}<tr><td><button class="link mono" onclick={() => store.pivot(`user:=${u}`)}>{u}</button></td><td class="num">{c.ok}</td><td class="num" class:bad={c.bad}>{c.bad}</td></tr>{/each}</tbody>
        </table>
      {:else}<div class="empty">No sudo / su activity.</div>{/if}
    </div>
    <div class="card">
      <h3>Account changes</h3>
      {#if acct.length}
        <table class="data">
          <thead><tr><th>Time</th><th>Event</th><th>Detail</th></tr></thead>
          <tbody>{#each acct as r}<tr><td class="mono">{fmtTime(r.ts)}</td><td><EventBadge event={String(r.fields.event)} /></td>
            <td class="mono">{r.fields.user ?? r.fields.group ?? ''}{r.fields.group && r.fields.user ? ` → ${r.fields.group}` : ''}{r.fields.uid !== undefined ? ` (uid ${r.fields.uid})` : ''}</td></tr>{/each}</tbody>
        </table>
      {:else}<div class="empty">No useradd / usermod / passwd events.</div>{/if}
    </div>
  </div>

  <div class="card">
    <h3>sudo &amp; su timeline</h3>
    {#if priv.length}
      <div class="scroll"><table class="data">
        <thead><tr><th>Time</th><th>Event</th><th>User</th><th>As</th><th>Command</th><th>Working dir</th></tr></thead>
        <tbody>
          {#each priv as r}
            <tr>
              <td class="mono">{fmtTime(r.ts)}</td>
              <td><EventBadge event={String(r.fields.event)} /></td>
              <td class="mono">{r.fields.user}</td>
              <td class="mono">{r.fields.target_user ?? ''}</td>
              <td class="mono cmd">{r.fields.command ?? ''}</td>
              <td class="mono muted">{r.fields.cwd ?? ''}</td>
            </tr>
          {/each}
        </tbody>
      </table></div>
    {:else}<div class="empty">No sudo or su events in the loaded files.</div>{/if}
  </div>
</div>

<style>
  .page { overflow: auto; padding: 16px; display: flex; flex-direction: column; gap: 14px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 14px; }
  .scroll { overflow: auto; max-height: 520px; }
  .cmd { word-break: break-all; }
  .bad { color: var(--bad); font-weight: 600; }
</style>
