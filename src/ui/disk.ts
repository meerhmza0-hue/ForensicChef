import type { EvidenceFile } from '../core/plugin';
import { h, icon, pathIcon } from './dom';
import { NtfsApp } from './ntfs';
import { diskKind, fmtSize, type DiskArtifact } from '../plugins/disk';

/**
 * MBR / GPT tool page. Same two tabs as NTFS (Dashboard and Data); the
 * dashboard opens with a partition map drawn from the loaded partition
 * table. Files only: disk images are refused.
 */
export class DiskApp extends NtfsApp {
  protected dropLabel(): string {
    return 'Drop MBR / GPT sector dumps or boot sectors';
  }

  protected async select(files: EvidenceFile[], msgs: string[]): Promise<EvidenceFile[]> {
    const out: EvidenceFile[] = [];
    let main = false;
    for (const f of files) {
      const k = await diskKind(f);
      if (k === 'too-big') { msgs.push(`${f.name} is ${fmtSize(f.size)}: disk images are not supported. Export the MBR / GPT sectors to a file and load that.`); continue; }
      if (!k) { msgs.push(`${f.name} is not an MBR, GPT or boot sector file`); continue; }
      if (k === 'mbr') { if (main) { msgs.push(`A second MBR dump (${f.name}) was skipped: open one disk at a time`); continue; } main = true; }
      out.push(f);
    }
    return out;
  }

  protected dashboard(): HTMLElement {
    const art = this.art as unknown as DiskArtifact;
    const card = (title: string, ...body: (Node | string | null)[]) => h('div', { class: 'dbox' }, h('h3', {}, title), ...body);
    const link = (label: string, id: string) => h('button', { type: 'button', class: 'linkish', onclick: () => this.openData(id) }, label);
    const ss = art.sectorSize;
    const g = art.gpt ?? art.backup;
    const m = art.mbr;
    const summary = h('div', { class: 'dgrid g4' });
    const scheme = m?.protective || (!m && g) ? 'GPT' : m ? 'MBR' : 'Boot sectors only';
    summary.append(card('Partition style', h('div', { class: 'big' }, scheme), h('div', { class: 'sub' }, `${ss}-byte sectors${g ? ` (found where "EFI PART" sits)` : ''}.`)));
    if (m) summary.append(card('MBR disk signature', h('div', { class: 'big mid mono' }, '0x' + m.diskSignature.toString(16).toUpperCase().padStart(8, '0')), h('div', { class: 'sub' }, m.protective ? 'Protective MBR in front of the GPT.' : 'Windows uses it in MountedDevices for MBR disks.')));
    if (g) summary.append(card('GPT disk GUID', h('div', { class: 'big mid mono' }, g.diskGuid), h('div', { class: 'sub' }, `${g.entries.length} used of ${g.entryCount} entries${g.entriesInFile < g.entryCount ? ` (${g.entriesInFile} in the file)` : ''}.`)));
    summary.append(card('Partitions', h('div', { class: 'big' }, link(String(art.parts.filter((p) => p.type !== '0xEE').length), 'parts')), h('div', { class: 'sub' }, `${art.boots.length} boot sector file${art.boots.length === 1 ? '' : 's'} loaded.`)));

    // Partition map, to scale, from the partition table only.
    const real = art.parts.filter((p) => p.type !== '0xEE' && p.type !== '0x05' && p.type !== '0x0F' && p.sectors).sort((a, b) => a.start - b.start);
    const segs: { label: string; sub: string; n: number; kind: string }[] = [];
    let cur = 0;
    const firstData = g ? Number(g.firstUsable) : 1;
    segs.push({ label: g ? 'MBR + GPT' : 'MBR', sub: `LBA 0 to ${firstData - 1}`, n: firstData, kind: 'meta' });
    cur = firstData;
    for (const p of real) {
      if (p.start > cur) segs.push({ label: 'Unallocated', sub: `${fmtSize((p.start - cur) * ss)}`, n: p.start - cur, kind: 'gap' });
      segs.push({ label: p.name || p.typeName || p.type, sub: `${fmtSize(p.sectors * ss)}${p.volume ? ` · ${p.volume.boot.fs}` : ''}`, n: p.sectors, kind: 'part' });
      cur = Math.max(cur, p.end + 1);
    }
    if (g && cur <= Number(g.lastUsable)) segs.push({ label: 'Unallocated', sub: fmtSize((Number(g.lastUsable) - cur + 1) * ss), n: Number(g.lastUsable) - cur + 1, kind: 'gap' });
    if (g) segs.push({ label: 'Backup GPT', sub: `from LBA ${Number(g.lastUsable) + 1}`, n: 33, kind: 'meta' });
    const total = segs.reduce((a, s) => a + s.n, 0) || 1;
    // Wide parts carry their label; every part carries its number, and the list below names them all.
    const map = h('div', { class: 'pmap', role: 'img', 'aria-label': 'Partition map' }, segs.map((s, i) => {
      const wide = s.n / total >= 0.2;
      const seg = h('div', { class: `pseg ${s.kind}`, title: `${i + 1}. ${s.label}\n${s.sub}` }, wide ? [h('b', {}, `${i + 1}. ${s.label}`), h('span', {}, s.sub)] : h('b', {}, String(i + 1)));
      seg.style.flexGrow = String(Math.max(s.n / total, 0.03));
      return seg;
    }));
    const legend = h('ul', { class: 'plegend' }, segs.map((s, i) => h('li', {}, h('span', { class: 'num' }, `${i + 1}.`), h('span', { class: `sw ${s.kind}` }), h('span', {}, s.label), h('span', { class: 'muted' }, s.sub))));
    const boxes: HTMLElement[] = [card('Partition map', map, legend, h('div', { class: 'sub' }, g ? 'Drawn to scale from the GPT usable range and entries. Very small parts are widened so they stay visible.' : 'Drawn to scale from the MBR entries. The disk size is not stored in an MBR, so space after the last partition is not shown.'))];

    const checks: [string, string, boolean?][] = [];
    if (m) {
      checks.push(['MBR end marker', m.signatureOk ? '55 AA' : 'not 55 AA', !m.signatureOk]);
      checks.push(['MBR boot code', m.bootCode.every((x) => !x) ? 'all zeros' : `SHA-256 ${m.bootCodeSha256.slice(0, 16)}…`]);
      if (m.bootStrings.length) checks.push(['Text in MBR boot code', m.bootStrings.join(' | ')]);
      if (m.missingEbr.length) checks.push(['Extended boot records not in the file', m.missingEbr.map((x) => `LBA ${x}`).join(', '), true]);
    }
    for (const x of [art.gpt, art.backup]) {
      if (!x) continue;
      const which = x === art.gpt ? 'Primary' : 'Backup';
      checks.push([`${which} GPT header CRC32`, x.headerCrcStored === x.headerCrcCalculated ? 'matches' : `stored 0x${x.headerCrcStored.toString(16).toUpperCase()}, calculated 0x${x.headerCrcCalculated.toString(16).toUpperCase()}`, x.headerCrcStored !== x.headerCrcCalculated]);
      checks.push([`${which} GPT entry array CRC32`, x.entriesCrcCalculated === undefined ? 'entries not fully in the file' : x.entriesCrcCalculated === x.entriesCrcStored ? 'matches' : 'does not match', x.entriesCrcCalculated !== undefined && x.entriesCrcCalculated !== x.entriesCrcStored]);
    }
    if (art.gpt && art.backup) checks.push(['Backup GPT compared with primary', art.backupDiffs.length ? `${art.backupDiffs.length} difference(s)` : 'same', art.backupDiffs.length > 0]);
    else if (art.gpt) checks.push(['Backup GPT', `not loaded (at LBA ${art.gpt.alternateLba}; export the last 33 sectors to compare)`]);
    const gapData = art.gaps.filter((x) => x.nonZero > 0);
    checks.push(['Unallocated ranges', `${art.gaps.length}${gapData.length ? `, ${gapData.length} with non-zero bytes in the loaded file` : ''}`, gapData.length > 0]);
    boxes.push(card('Checks (facts, no verdicts)', h('table', { class: 'mini' }, h('tbody', {}, checks.map(([k, v, warn]) => h('tr', {}, h('td', { class: 'wrap half' }, k), h('td', { class: warn ? 'warn wrap' : 'mono wrap' }, v)))))));

    const vols = art.parts.filter((p) => p.volume);
    boxes.push(card('Volumes from loaded boot sectors', vols.length ? h('table', { class: 'mini' },
      h('thead', {}, h('tr', {}, h('th', {}, 'Partition'), h('th', {}, 'File system'), h('th', {}, 'Volume serial'), h('th', {}, 'Matched by'))),
      h('tbody', {}, vols.map((p) => h('tr', {}, h('td', {}, `${p.scheme} #${p.index}`), h('td', {}, p.volume!.boot.fs), h('td', { class: 'mono' }, p.volume!.boot.serial32 ?? ''), h('td', {}, p.volume!.how)))))
      : h('p', { class: 'muted' }, art.boots.length ? 'The loaded boot sectors did not match a partition start or size.' : 'Load a partition\'s boot sector (for NTFS, $Boot) to see its volume serial here. LNK files and Prefetch record that serial.')));
    boxes.push(card('MountedDevices values', h('div', { class: 'sub' }, 'What Windows stores for each partition under SYSTEM\\MountedDevices. Search for these bytes in the Registry viewer to see which drive letter or volume GUID used the partition.'),
      h('table', { class: 'mini' }, h('tbody', {}, art.parts.filter((p) => p.mounted).map((p) => h('tr', {}, h('td', { class: 'wrap third' }, `${p.scheme} #${p.index} ${p.name || p.typeName}`), h('td', { class: 'mono wrap' }, p.mounted)))))));
    return h('div', { class: 'dash' }, summary, h('div', { class: 'dgrid g2' }, ...boxes));
  }

  protected infoView(): HTMLElement[] {
    const art = this.art as unknown as DiskArtifact;
    const pairs: [string, string][] = [];
    for (const s of art.sources) {
      pairs.push([s.role, s.file.path]);
      pairs.push(['Size', `${s.file.size.toLocaleString('en-US')} bytes`]);
      pairs.push(['SHA-256', s.sha256AtLoad]);
      if (s.unchanged === false) pairs.push(['WARNING', `The file changed while it was being read. SHA-256 after parsing: ${s.sha256AtCheck}`]);
    }
    return [h('div', { class: 'pathbar' }, h('h1', {}, 'File information'), h('div', { class: 'sub' }, art.subtitle)),
      h('div', { class: 'dash' }, h('div', { class: 'dbox' }, h('table', { class: 'mini' }, h('tbody', {}, pairs.map(([k, v]) => h('tr', {}, h('td', {}, k), h('td', { class: 'mono' }, v)))))))];
  }

  protected welcome(): HTMLElement {
    const c = this.plugin.card;
    return h('div', { class: `welcome tone-${c.tone}` },
      h('span', { class: 'card-icon big' }, pathIcon(c.icon, 34)),
      h('h1', {}, 'Open MBR / GPT sector files'),
      h('p', {}, 'Load an exported MBR (sector 0) or GPT dump (sectors 0 to 33, or the first 1 MB of the disk). Add the backup GPT (the last 33 sectors) to compare it, and partition boot sectors such as $Boot to see volume serials. Disk images are not supported.'),
      h('div', { class: 'dropzone' },
        h('div', { class: 'choices' }, h('button', { type: 'button', class: 'btn primary big', onclick: () => this.fileInput.click() }, icon('file', 18), 'Select files')),
        h('span', { class: 'muted' }, 'or drop the files anywhere on this page'),
        h('div', { class: 'chips' }, c.accepts.map((x) => h('span', { class: 'chip' }, x)))),
      h('ul', { class: 'promises' },
        h('li', {}, 'Runs fully offline. The page blocks all network requests.'),
        h('li', {}, 'Evidence files are only read, never modified.'),
        h('li', {}, 'Partition tables and boot sectors store no times.')));
  }
}
