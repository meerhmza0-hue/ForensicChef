/** Detect compression by magic bytes and decompress natively in the browser. */
export function sniffCompression(b: Uint8Array): 'gzip' | 'deflate' | null {
  if (b.length >= 2 && b[0] === 0x1f && b[1] === 0x8b) return 'gzip';
  // zlib header: CMF=0x78 with valid FCHECK
  if (b.length >= 2 && b[0] === 0x78 && ((b[0] << 8) | b[1]) % 31 === 0) return 'deflate';
  return null;
}

export async function decompress(data: Uint8Array, kind: 'gzip' | 'deflate'): Promise<Uint8Array> {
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
