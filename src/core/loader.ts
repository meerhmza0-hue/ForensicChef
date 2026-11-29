import type { ArtifactPlugin, Claim, EvidenceFile, OpenedArtifact, PluginContext } from './plugin';
import { sha256File, sha256Hex } from './hash';

/** Wrap a browser File as read-only evidence. File has no write API. */
export function fromFile(file: File, relPath?: string): EvidenceFile {
  return {
    name: file.name,
    path: relPath || (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name,
    size: file.size,
    lastModified: file.lastModified,
    async peek(n: number) {
      return new Uint8Array(await file.slice(0, n).arrayBuffer());
    },
    async read() {
      return new Uint8Array(await file.arrayBuffer());
    },
    async readRange(offset: number, length: number) {
      return new Uint8Array(await file.slice(offset, offset + length).arrayBuffer());
    },
  };
}

/** Wrap bytes already in memory (used by tests). */
export function fromBytes(name: string, bytes: Uint8Array, path = name): EvidenceFile {
  return {
    name,
    path,
    size: bytes.length,
    async peek(n) {
      return bytes.slice(0, n);
    },
    async read() {
      return bytes.slice();
    },
    async readRange(offset: number, length: number) {
      return bytes.slice(offset, offset + length);
    },
  };
}

let idCounter = 0;
export const context: PluginContext = {
  hash: sha256Hex,
  hashFile: (f, p) => sha256File(f, p),
  newId(prefix: string) {
    idCounter += 1;
    return `${prefix}-${idCounter}`;
  },
};

export interface LoadResult {
  opened: OpenedArtifact[];
  skipped: EvidenceFile[];
  errors: { file: EvidenceFile; message: string }[];
}

/**
 * Offer the batch to each plugin in turn, open what they claim, then re-read
 * every source file from disk and compare hashes to show it is unchanged.
 */
export async function loadEvidence(
  plugins: ArtifactPlugin[],
  files: EvidenceFile[],
  onProgress?: (msg: string, fraction?: number) => void,
): Promise<LoadResult> {
  let remaining = files.slice();
  const claims: Claim[] = [];
  for (const p of plugins) {
    const got = await p.claim(remaining);
    const used = new Set<EvidenceFile>();
    for (const c of got) {
      used.add(c.primary);
      c.related.forEach((r) => used.add(r));
    }
    claims.push(...got);
    remaining = remaining.filter((f) => !used.has(f));
  }

  const opened: OpenedArtifact[] = [];
  const errors: LoadResult['errors'] = [];
  for (const c of claims) {
    const plugin = plugins.find((p) => p.id === c.pluginId)!;
    onProgress?.(`Parsing ${c.primary.path}…`);
    try {
      const ctx: PluginContext = { ...context, progress: onProgress ? async (m, f) => { onProgress(m, f); await nextFrame(); } : undefined };
      const art = await plugin.open(c, ctx);
      onProgress?.(`Verifying SHA-256 of ${c.primary.path}…`, 0.97);
      await nextFrame();
      await verifySources(art, onProgress ? async (name, f) => { onProgress(`Verifying SHA-256 of ${name}…`, 0.97 + 0.03 * f); await nextFrame(); } : undefined);
      opened.push(art);
    } catch (e) {
      errors.push({ file: c.primary, message: e instanceof Error ? e.message : String(e) });
    }
  }
  return { opened, skipped: remaining, errors };
}

/** Files above this size are hashed in slices instead of read whole. */
export const BIG_FILE = 64 * 1024 * 1024;

/** Re-read each source from disk and record whether its hash still matches. */
export async function verifySources(art: OpenedArtifact, progress?: (name: string, fraction: number) => void | Promise<void>): Promise<void> {
  for (const s of art.sources) {
    s.sha256AtCheck = s.file.size > BIG_FILE ? await sha256File(s.file, (f) => progress?.(s.file.name, f)) : await sha256Hex(await s.file.read());
    s.unchanged = s.sha256AtCheck === s.sha256AtLoad;
  }
}

/** Let the page repaint (so progress shows) before more work runs. */
export function nextFrame(): Promise<void> {
  return new Promise((r) => setTimeout(r, 0));
}
