<script lang="ts">
  import { store, type View } from './ui/store.svelte';
  import { PARSERS } from './parsers';
  import RecordsView from './ui/RecordsView.svelte';
  import AttacksView from './ui/AttacksView.svelte';
  import SessionsView from './ui/SessionsView.svelte';
  import PrivilegeView from './ui/PrivilegeView.svelte';
  import OverviewView from './ui/OverviewView.svelte';
  import { groupRotated } from './views/rotation';
  import type { FileInfo } from './core/types';
  import { dropEntries, filesFromEntries, filesFromPicker } from './ui/folders';

  let dragging = $state(false);
  let input: HTMLInputElement;
  let folderInput: HTMLInputElement;
  let forced = $state('');

  const recs = $derived(store.hiddenFiles.length ? store.records.filter((r) => !store.hiddenFiles.includes(r.file)) : store.records);

  const VIEWS: { id: View; label: string; hint: string }[] = [
    { id: 'overview', label: 'Overview', hint: 'Volume, sources, event mix' },
    { id: 'records', label: 'Records', hint: 'Search & filter every line' },
    { id: 'attacks', label: 'SSH attacks', hint: 'Brute force by source IP' },
    { id: 'sessions', label: 'Logins & reboots', hint: 'wtmp sessions, SSH logins' },
    { id: 'privilege', label: 'Privilege & accounts', hint: 'sudo, su, user changes' },
  ];

  function drop(e: DragEvent) {
    e.preventDefault();
    dragging = false;
    const dt = e.dataTransfer;
    if (!dt) return;
    // Entries must be taken synchronously, inside the drop event.
    const entries = dropEntries(dt);
    if (entries) {
      const label = entries.length === 1 ? entries[0].name : `${entries.length} dropped items`;
      filesFromEntries(entries).then(({ files, skipped }) => addFolder(label, files, skipped))
        .catch((err) => store.errors.push(`${label}: could not read folder (${err?.message ?? err})`));
    } else if (dt.files.length) store.addFiles(dt.files, forced || undefined);
  }
  function addFolder(label: string, files: File[], skipped: number) {
    store.notes.push(`${label}: folder, ${files.length} file${files.length === 1 ? '' : 's'}${skipped ? ` (skipped ${skipped} empty or macOS metadata)` : ''}`);
    store.addFiles(files, forced || undefined);
  }
  /** "log/apt/history.log" -> ["log/apt/", "history.log"] */
  const splitPath = (p: string) => { const k = p.lastIndexOf('/') + 1; return [p.slice(0, k), p.slice(k)]; };
  const kb = (n: number) => (n > 1 << 20 ? `${(n / (1 << 20)).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);
  const parserName = (id: string) => PARSERS.find((p) => p.id === id)?.name ?? id;

  // Rotated copies (auth.log.1, auth.log.2.gz …) collapse under the live file's name.
  const groups = $derived(groupRotated(store.files));
  let expanded = $state<string[]>([]);
  const sum = (fs: FileInfo[], k: 'records' | 'size' | 'errors') => fs.reduce((n, f) => n + f[k], 0);
  function setYear(id: number, v: string) {
    const y = Math.trunc(+v);
    if (v.trim() && y >= 1970 && y <= 2100) store.setYear(id, y);
  }
  function indeterminate(node: HTMLInputElement, on: boolean) {
    node.indeterminate = on;
    return { update: (v: boolean) => { node.indeterminate = v; } };
  }
</script>

{#snippet fileRow(f: FileInfo)}
  <li class:hidden={store.hiddenFiles.includes(f.id)}>
    <label>
      <input type="checkbox" checked={!store.hiddenFiles.includes(f.id)} onchange={() => store.toggleFile(f.id)} />
      <span class="fname" title={f.name}>{splitPath(f.name)[1]}</span>
    </label>
    {#if splitPath(f.name)[0]}<div class="dir muted" title={f.name}>{splitPath(f.name)[0]}</div>{/if}
    <button class="link x" title="Remove" aria-label="Remove {f.name}" onclick={() => store.removeFile(f.id)}>×</button>
    <div class="meta muted">
      {parserName(f.parser)}{f.compressed ? ` · ${f.compressed}` : ''} · {f.records.toLocaleString()} rec · {kb(f.size)} · {f.ms} ms
      {#if f.errors}<span class="warn"> · {f.errors} unparsed</span>{/if}
    </div>
    {#if f.yearless || f.year}
      <form class="year" onsubmit={(e) => { e.preventDefault(); const v = new FormData(e.currentTarget).get('y'); setYear(f.id, String(v ?? '')); }}>
        {#if f.year}
          <span>Year set to <strong>{f.year}</strong></span>
          <button type="button" class="link" onclick={() => store.setYear(f.id, undefined)}>clear</button>
        {:else}
          <span class="warn" title="These log lines carry no year. ForensicChef does not guess it: times show as ????-MM-DD until you set the year.">No year in log</span>
          <input name="y" type="number" min="1970" max="2100" placeholder="year" aria-label="Year for {f.name}" />
          <button class="link">set</button>
        {/if}
      </form>
    {/if}
  </li>
{/snippet}

<svelte:window ondragover={(e) => { e.preventDefault(); dragging = true; }} ondragleave={(e) => { if (!e.relatedTarget) dragging = false; }} ondrop={drop} />

<div class="shell">
  <header>
    <div class="brand"><svg class="logo" viewBox="0 0 16 16" width="18" height="18" aria-hidden="true"><circle cx="8" cy="8" r="7" fill="none" stroke="currentColor" stroke-width="1.6"/><path d="M8 1a7 7 0 0 0 0 14z" fill="currentColor"/></svg> ForensicChef</div>
    <div class="tagline muted">Forensic in Your Browser</div>
    <div class="privacy" title="A Content-Security-Policy with connect-src 'none' blocks every network request from this page. Files are read locally and never uploaded.">
      <span class="dot"></span> Offline-only · nothing leaves this tab
    </div>
  </header>

  <aside>
    <section>
      <button class="drop" class:dragging onclick={() => input.click()}>
        <strong>Drop log files</strong>
        <span class="muted">files, folders or archives · or click to browse</span>
        <span class="muted small">systemd .journal · auth.log · syslog · audit.log · access.log · wtmp · btmp · lastlog · dpkg/apt/yum · passwd/shadow · shell history · .gz .xz .zst · .tar .tar.gz .zip</span>
      </button>
      <button class="link small pick-folder" onclick={() => folderInput.click()}>Choose a folder (e.g. /var/log)…</button>
      <input bind:this={input} type="file" multiple hidden onchange={(e) => { const f = e.currentTarget.files; if (f) store.addFiles(f, forced || undefined); e.currentTarget.value = ''; }} />
      <input bind:this={folderInput} type="file" webkitdirectory multiple hidden onchange={(e) => {
        const list = e.currentTarget.files;
        if (list?.length) { const { files, skipped } = filesFromPicker(list); addFolder(files[0]?.name.split('/')[0] ?? 'folder', files, skipped); }
        e.currentTarget.value = '';
      }} />
      <label class="small muted force">Format
        <select bind:value={forced}>
          <option value="">Auto-detect</option>
          {#each PARSERS as p}<option value={p.id}>{p.name}</option>{/each}
        </select>
      </label>
    </section>

    {#if store.files.length || store.pending.length || store.errors.length || store.notes.length}
      <section>
        <div class="sect-head"><span>Files</span>{#if store.files.length}<button class="link small" onclick={() => store.clear()}>Clear all</button>{/if}</div>
        <ul class="files">
          {#each groups as g (g.key)}
            {#if g.files.length === 1}
              {@render fileRow(g.files[0])}
            {:else}
              {@const ids = g.files.map((f) => f.id)}
              {@const shown = ids.filter((id) => !store.hiddenFiles.includes(id)).length}
              {@const open = expanded.includes(g.key)}
              <li class="group" class:hidden={!shown}>
                <label>
                  <input type="checkbox" checked={shown > 0} use:indeterminate={shown > 0 && shown < ids.length}
                    onchange={(e) => { const show = shown < ids.length; store.setVisible(ids, show); e.currentTarget.checked = show; }} />
                  <span class="fname" title="{g.name} and its rotated copies">{splitPath(g.name)[1]}</span>
                </label>
                {#if splitPath(g.name)[0]}<div class="dir muted" title={g.name}>{splitPath(g.name)[0]}</div>{/if}
                <button class="link caret" aria-expanded={open} aria-label="{open ? 'Hide' : 'Show'} the {ids.length} files of {g.name}"
                  onclick={() => (expanded = open ? expanded.filter((k) => k !== g.key) : [...expanded, g.key])}>{open ? '▾' : '▸'}</button>
                <button class="link x" title="Remove all {ids.length} files" aria-label="Remove {g.name} and its rotated copies" onclick={() => store.removeFiles(ids)}>×</button>
                <div class="meta muted">
                  {parserName(g.files[0].parser)} · {ids.length} files{shown < ids.length ? ` (${shown} shown)` : ''} · {sum(g.files, 'records').toLocaleString()} rec · {kb(sum(g.files, 'size'))}
                  {#if sum(g.files, 'errors')}<span class="warn"> · {sum(g.files, 'errors')} unparsed</span>{/if}
                </div>
                {#if open}<ul class="files members">{#each g.files as f (f.id)}{@render fileRow(f)}{/each}</ul>{/if}
              </li>
            {/if}
          {/each}
          {#if store.pending.length > 3}<li class="muted">Parsing {store.pending.length} files…</li>
          {:else}{#each store.pending as p (p.id)}<li class="muted">Parsing {p.name}…</li>{/each}{/if}
          {#each store.notes as n}<li class="note muted">{n}</li>{/each}
          {#each store.errors as e}<li class="err">{e}</li>{/each}
        </ul>
      </section>
    {/if}

    <nav>
      {#each VIEWS as v}
        <button class:active={store.view === v.id} onclick={() => (store.view = v.id)}>
          <span>{v.label}</span><span class="muted small">{v.hint}</span>
        </button>
      {/each}
    </nav>
  </aside>

  <main>
    {#if !store.records.length && !store.pending.length}
      <div class="welcome">
        <h1>Drop a log file to begin</h1>
        <p class="muted">ForensicChef parses Linux logs entirely inside this browser tab. Files are read from your disk by JavaScript running locally;
          a Content-Security-Policy forbids any network connection, so log contents cannot be sent anywhere.</p>
        <ul class="muted">
          <li><strong>Text:</strong> auth.log, secure, syslog, messages, kern.log (RFC 3164, RFC 5424, ISO-8601 rsyslog)</li>
          <li><strong>systemd journal:</strong> binary <code>.journal</code> files (regular &amp; compact, zstd / lz4 / xz), plus <code>journalctl -o json</code> and <code>-o export</code></li>
          <li><strong>Audit:</strong> audit.log (auditd raw &amp; enriched), with hex-decoded commands</li>
          <li><strong>Web:</strong> nginx / Apache access logs (common, combined, vhost), attack patterns tagged</li>
          <li><strong>Packages:</strong> dpkg.log, apt history.log, yum.log, dnf.rpm.log</li>
          <li><strong>Accounts:</strong> /etc/passwd, shadow, group — UID 0 backdoors, empty / weak hashes</li>
          <li><strong>Shell history:</strong> bash, zsh, fish — reverse shells, history wiping, persistence flagged</li>
          <li><strong>Binary:</strong> wtmp, btmp, utmp, lastlog (Linux x86-64 / ARM64)</li>
          <li><strong>Compressed:</strong> rotated <code>.gz</code>, <code>.xz</code> and <code>.zst</code> files are decompressed in the page</li>
          <li><strong>Whole collections:</strong> drop a folder such as <code>/var/log</code>, or a <code>.tar</code>, <code>.tar.gz</code>, <code>.tar.xz</code> or <code>.zip</code> of one; every file inside is parsed</li>
        </ul>
      </div>
    {:else if store.view === 'records'}<RecordsView {recs} />
    {:else if store.view === 'attacks'}<AttacksView {recs} />
    {:else if store.view === 'sessions'}<SessionsView {recs} />
    {:else if store.view === 'privilege'}<PrivilegeView {recs} />
    {:else}<OverviewView {recs} />
    {/if}
  </main>
</div>

{#if dragging}<div class="overlay">Drop to parse locally</div>{/if}

<style>
  .shell { display: grid; grid-template-columns: 290px 1fr; grid-template-rows: 48px 1fr; height: 100vh; }
  header { grid-column: 1 / -1; display: flex; align-items: center; gap: 16px; padding: 0 16px; background: var(--panel); border-bottom: 1px solid var(--border); }
  .brand { font-weight: 700; font-size: 15px; display: flex; gap: 8px; align-items: center; }
  .logo { color: var(--accent); }
  .privacy { margin-left: auto; display: flex; align-items: center; gap: 8px; font-size: 12px; color: var(--good); background: var(--good-soft); padding: 4px 10px; border-radius: 999px; }
  .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--good); }
  aside { background: var(--panel); border-right: 1px solid var(--border); overflow: auto; display: flex; flex-direction: column; }
  aside section { padding: 12px; border-bottom: 1px solid var(--border); }
  .drop { width: 100%; display: flex; flex-direction: column; gap: 4px; padding: 18px 10px; border: 1.5px dashed var(--border); background: var(--panel-2); border-radius: 10px; text-align: center; }
  .drop.dragging, .drop:hover { border-color: var(--accent); background: var(--accent-soft); }
  .small { font-size: 11px; }
  .force { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-top: 10px; }
  .force select { flex: 1; font-size: 12px; padding: 3px 6px; }
  .sect-head { display: flex; justify-content: space-between; font-weight: 600; margin-bottom: 6px; }
  .files { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 8px; }
  .files li { position: relative; }
  .files li.hidden { opacity: 0.5; }
  .files label { display: flex; gap: 6px; align-items: center; padding-right: 18px; }
  .fname { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-weight: 500; }
  .x { position: absolute; right: 0; top: 0; font-size: 16px; line-height: 1; color: var(--muted); }
  .group > label { padding-right: 40px; }
  .caret { position: absolute; right: 20px; top: 0; font-size: 13px; line-height: 1.2; color: var(--muted); }
  .members { margin: 8px 0 2px 22px; padding-left: 8px; border-left: 1px solid var(--border); }  .meta { font-size: 11px; padding-left: 22px; }
  .dir { font-size: 11px; padding-left: 22px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .note { font-size: 11px; }
  .year { display: flex; align-items: center; gap: 6px; font-size: 11px; padding: 3px 0 0 22px; }
  .year input { width: 64px; font-size: 11px; padding: 1px 4px; }
  .pick-folder { display: block; margin: 8px auto 0; }
  .warn { color: var(--warn); }
  .err { color: var(--bad); font-size: 12px; }
  nav { padding: 8px; display: flex; flex-direction: column; gap: 2px; }
  nav button { display: flex; flex-direction: column; align-items: flex-start; border: none; background: none; padding: 7px 10px; border-radius: 6px; text-align: left; }
  nav button:hover { background: var(--panel-2); }
  nav button.active { background: var(--accent-soft); }
  nav button.active > span:first-child { color: var(--accent); font-weight: 600; }
  main { overflow: hidden; display: flex; flex-direction: column; min-width: 0; }
  .welcome { max-width: 640px; margin: 10vh auto; padding: 0 24px; }
  .welcome h1 { font-size: 22px; margin: 0 0 8px; }
  .welcome li { margin: 4px 0; }
  .overlay { position: fixed; inset: 0; background: color-mix(in srgb, var(--accent) 18%, transparent); display: grid; place-items: center; font-size: 20px; font-weight: 600; color: var(--accent); pointer-events: none; border: 3px dashed var(--accent); }
  @media (max-width: 760px) {
    .shell { grid-template-columns: 1fr; grid-template-rows: 48px auto 1fr; height: auto; min-height: 100vh; }
    .tagline { display: none; }
    aside { border-right: none; border-bottom: 1px solid var(--border); }
    main { min-height: 70vh; }
  }
</style>
