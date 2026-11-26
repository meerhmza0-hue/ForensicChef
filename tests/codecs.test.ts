import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { lz4Block, systemdLz4 } from '../src/core/lz4';
import { isXz, unxz } from '../src/core/xz';

// Vectors were produced by Python's lzma (liblzma) and lz4 (liblz4) modules from the
// same formulas as below, so a byte-exact match means we agree with the reference libraries.
const fx = (n: string) => new Uint8Array(readFileSync(new URL(`./fixtures/codec/${n}`, import.meta.url)));
const enc = (s: string) => new TextEncoder().encode(s);

function rand(n: number, seed = 1): Uint8Array {
  const b = new Uint8Array(n);
  let x = seed;
  for (let i = 0; i < n; i++) {
    x = (Math.imul(x, 1103515245) + 12345) & 0x7fffffff;
    b[i] = (x >>> 16) & 0xff;
  }
  return b;
}
function text(lines: number): Uint8Array {
  let s = '';
  for (let i = 0; i < lines; i++) s += `line ${i % 1000}: the quick brown fox jumps over the lazy dog\n`;
  return enc(s);
}
const cat = (...p: Uint8Array[]) => { const o = new Uint8Array(p.reduce((n, x) => n + x.length, 0)); let k = 0; for (const x of p) { o.set(x, k); k += x.length; } return o; };
// Compare via Buffer so a mismatch reports compactly instead of diffing megabytes.
const same = (a: Uint8Array, b: Uint8Array) => expect(Buffer.from(a).equals(Buffer.from(b))).toBe(true);

describe('xz (LZMA2)', () => {
  it('decodes systemd-style xz (preset 0, no check)', () => {
    expect(isXz(fx('hello.xz'))).toBe(true);
    expect(new TextDecoder().decode(unxz(fx('hello.xz')))).toBe('hello journal\n');
  });
  it('decodes multi-chunk LZMA2 output (3.6 MB, CRC64)', () => same(unxz(fx('text.xz')), text(60000)));
  it('decodes uncompressed chunks of incompressible data (CRC32)', () => same(unxz(fx('rand.xz')), rand(70000)));
  it('decodes mixed chunk types with state resets (SHA-256, preset 9)', () =>
    same(unxz(fx('mixed.xz')), cat(rand(20000), text(3000), rand(5000, 7))));
  it('decodes concatenated streams with stream padding', () =>
    expect(new TextDecoder().decode(unxz(fx('concat.xz')))).toBe('first stream\nsecond stream\n'));
  it('rejects corrupt input and output beyond the limit instead of hanging', () => {
    const bad = fx('text.xz').slice();
    bad[40] ^= 0xff;
    expect(() => unxz(bad)).toThrow();
    expect(() => unxz(fx('text.xz'), 1 << 20)).toThrow(/limit/);
  });
});

describe('lz4 (systemd blob)', () => {
  it('decodes text', () => same(systemdLz4(fx('text.lz4')), text(2000)));
  it('decodes overlapping offset-1 matches and long match lengths', () =>
    same(systemdLz4(fx('run.lz4')), cat(enc('a'.repeat(5000)), enc('b'))));
  it('decodes literal-only blocks with long literal lengths', () => same(systemdLz4(fx('rand.lz4')), rand(3000)));
  it('decodes high-compression output', () => same(systemdLz4(fx('text-hc.lz4')), text(8000)));
  it('rejects bad offsets and size mismatches', () => {
    expect(() => lz4Block(new Uint8Array([0x10, 0x61, 0x05, 0x00]), 10)).toThrow(/offset/);
    expect(() => lz4Block(new Uint8Array([0x30, 0x61, 0x62, 0x63]), 5)).toThrow(/produced/);
  });
});
