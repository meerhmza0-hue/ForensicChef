<script lang="ts">
  import { EVENT_INFO } from '../parsers/security';
  let { event }: { event: string } = $props();
  const info = $derived(EVENT_INFO[event] ?? { label: event, tone: 'info' as const });
</script>
<span class="badge {info.tone}" title={event}>{info.label}</span>
<style>
  .badge { display: inline-block; padding: 0 7px; border-radius: 999px; font-size: 11px; line-height: 18px; white-space: nowrap; }
  .bad { background: var(--bad-soft); color: var(--bad); }
  .good { background: var(--good-soft); color: var(--good); }
  .warn { background: var(--warn-soft); color: var(--warn); }
  .info { background: var(--info-soft); color: var(--info); }
</style>
