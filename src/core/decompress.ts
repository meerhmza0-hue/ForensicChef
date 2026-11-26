import { decompress as unzstd } from 'fzstd';
import { isXz, unxz } from './xz';

type Kind = 'gzip' | 'deflate' | 'xz' | 'zstd';

/** Detect compression by magic bytes and decompress in the browser. */
export function sniffCompression(b: Uint8Array): Kind | null {
  if (b.length >= 2 && b[0] === 0x1f && b[1] === 0x8b) return 'gzip';
  if (isXz(b)) return 'xz';
  if (b.length >= 4 && b[0] === 0x28 && b[1] === 0xb5 && b[2] === 0x2f && b[3] === 0xfd) return 'zstd';
  // zlib header: CMF=0x78 with valid FCHECK
  if (b.length >= 2 && b[0] === 0x78 && ((b[0] << 8) | b[1]) % 31 === 0) return 'deflate';
  return null;
}

/** Whole-file xz / zstd limit (they decode in memory, not as a stream). */
const MAX_OUT = 1 << 30;

export async function decompress(data: Uint8Array, kind: Kind): Promise<Uint8Array> {
  if (kind === 'xz') return unxz(data, MAX_OUT);
  if (kind === 'zstd') return unzstd(data);
  const stream = new Blob([data as BlobPart]).stream().pipeThrough(new DecompressionStream(kind));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

/** Decompress repeatedly (handles e.g. .gz of .gz). Returns final bytes and the chain applied. */
export async function unwrap(data: Uint8Array): Promise<{ data: Uint8Array; chain: string[] }> {
  const chain: string[] = [];
  for (let k = sniffCompression(data); k && chain.length < 4; k = sniffCompression(data)) {
    data = await decompress(data, k);
    chain.push(k);
  }
  return { data, chain };
}
