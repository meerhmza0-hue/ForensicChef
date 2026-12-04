/**
 * Offline check tool (Node): parse .evtx files with ForensicChef's parser
 * and write one JSON line per record, for comparing with EvtxECmd.
 * Only reads the evidence.
 *
 *   node dist/dump-evtx.mjs <folder-or-file> [out.jsonl]
 */
import { readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { join, basename } from 'node:path';
import { parseEvtx } from '../src/plugins/evtx/evtx';
import { toXml } from '../src/plugins/evtx/binxml';

const [, , target, out] = process.argv;
if (!target) {
  console.error('usage: node dump-evtx.mjs <folder-or-file> [out.jsonl] [--xml]');
  process.exit(2);
}
const withXml = process.argv.includes('--xml');
const files = statSync(target).isDirectory() ? readdirSync(target).filter((f) => /\.evtx$/i.test(f)).map((f) => join(target, f)) : [target];
const lines: string[] = [];
let live = 0, rec = 0, errs = 0;
for (const f of files.sort()) {
  const bytes = new Uint8Array(readFileSync(f));
  try {
    const p = parseEvtx(bytes);
    const bad = p.records.filter((r) => r.error);
    live += p.records.length; rec += p.recovered.length; errs += bad.length;
    console.log(`${basename(f).padEnd(64)} live=${p.records.length} recovered=${p.recovered.length} (dupes ${p.recovered.filter((r) => r.recovered?.sameAsLive !== undefined).length}) errors=${bad.length} chunks=${p.chunks.filter((c) => c.valid).length}/${p.chunks.length} hdr=${p.header.chunkCount} flags=${p.header.flags} ${p.warnings.join('; ')}`);
    for (const r of bad.slice(0, 3)) console.log(`   ! record ${r.recordId} @${r.offset}: ${r.error}`);
    for (const r of [...p.records, ...p.recovered]) {
      const o: Record<string, unknown> = { file: basename(f), recordId: String(r.recordId), written: r.written, offset: r.offset, chunk: r.chunk, recovered: r.recovered ? { where: r.recovered.where, sameAsLive: r.recovered.sameAsLive === undefined ? null : String(r.recovered.sameAsLive) } : null, error: r.error ?? null, fields: r.fields };
      if (withXml && !r.error) o.xml = toXml(r.tree());
      lines.push(JSON.stringify(o));
    }
  } catch (e) {
    console.log(`${basename(f).padEnd(64)} NOT PARSED: ${e instanceof Error ? e.message : e}`);
  }
}
console.log(`total live=${live} recovered=${rec} decode errors=${errs}`);
if (out) writeFileSync(out, lines.join('\n') + '\n');
