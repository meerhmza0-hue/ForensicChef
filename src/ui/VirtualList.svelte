<script lang="ts" generics="T">
  import type { Snippet } from 'svelte';

  let { items, rowHeight = 24, row, overscan = 20 }: {
    items: T[]; rowHeight?: number; row: Snippet<[T, number]>; overscan?: number;
  } = $props();

  let scrollTop = $state(0);
  let height = $state(600);
  let viewport: HTMLDivElement;

  const start = $derived(Math.max(0, Math.floor(scrollTop / rowHeight) - overscan));
  const end = $derived(Math.min(items.length, Math.ceil((scrollTop + height) / rowHeight) + overscan));
  const visible = $derived(items.slice(start, end));

  // Jump back to the top when the item set changes (new filter).
  $effect(() => { void items; if (viewport) { viewport.scrollTop = 0; scrollTop = 0; } });
</script>

<div class="viewport" bind:this={viewport} bind:clientHeight={height} onscroll={(e) => (scrollTop = e.currentTarget.scrollTop)}>
  <div style="height:{items.length * rowHeight}px; position:relative">
    <div style="transform:translateY({start * rowHeight}px)">
      {#each visible as item, k (start + k)}
        {@render row(item, start + k)}
      {/each}
    </div>
  </div>
</div>

<style>
  .viewport { overflow: auto; height: 100%; contain: strict; }
</style>
